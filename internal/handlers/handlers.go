// Package handlers provides HTTP request handlers for the API.
package handlers

import (
	"net/url"
	"strconv"
	"strings"

	"github.com/Turbootzz/vaultwarden-api/internal/audit"
	"github.com/Turbootzz/vaultwarden-api/internal/auth"
	"github.com/Turbootzz/vaultwarden-api/internal/validators"
	"github.com/Turbootzz/vaultwarden-api/internal/vaultwarden"
	"github.com/Turbootzz/vaultwarden-api/pkg/logger"
	"github.com/Turbootzz/vaultwarden-api/pkg/passgen"
	"github.com/Turbootzz/vaultwarden-api/pkg/totp"
	"github.com/gofiber/fiber/v2"
)

// decodeName URL-decodes a path parameter (Fiber does not auto-decode).
func decodeName(raw string) string {
	decoded, err := url.PathUnescape(raw)
	if err != nil {
		return raw
	}
	return decoded
}

// Handler contains all HTTP handlers.
type Handler struct {
	vaultClient *vaultwarden.Client
	audit       *audit.Logger
}

// NewHandler creates a new handler instance.
func NewHandler(vaultClient *vaultwarden.Client, auditLog *audit.Logger) *Handler {
	return &Handler{
		vaultClient: vaultClient,
		audit:       auditLog,
	}
}

// keyName returns the authenticated key's name (or "?" if absent).
func keyName(c *fiber.Ctx) string {
	if k := auth.KeyFromCtx(c); k != nil {
		return k.Name
	}
	return "?"
}

// aud from logs an audit event for the current request.
func (h *Handler) aud(c *fiber.Ctx, action, item, result, detail string) {
	h.audit.Log(audit.Event{
		Key:    keyName(c),
		Action: action,
		Item:   item,
		Result: result,
		IP:     c.IP(),
		Detail: detail,
	})
}

// authorizeItem checks that the calling key is allowed to access the given
// item based on the item's collections. Returns true if allowed; otherwise it
// writes a 404 (to avoid leaking item existence across collection boundaries),
// audits the denial, and returns false.
func (h *Handler) authorizeItem(c *fiber.Ctx, action string, item vaultwarden.DecryptedItem) bool {
	key := auth.KeyFromCtx(c)
	if key == nil {
		return false
	}
	cols := h.vaultClient.CollectionNamesForItem(item)
	if !key.AllowsItem(cols) {
		h.aud(c, action, item.Name, audit.ResultDenied, "collection scope")
		c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "item not found"})
		return false
	}
	return true
}

// HealthCheck handles GET /health.
func (h *Handler) HealthCheck(c *fiber.Ctx) error {
	return c.JSON(fiber.Map{
		"status":  "ok",
		"service": "vaultwarden-api",
	})
}

// GetSecret handles GET /secret/:name.
func (h *Handler) GetSecret(c *fiber.Ctx) error {
	secretName := decodeName(c.Params("name"))

	if secretName == "" {
		logger.Warn.Println("Secret name not provided")
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "secret name is required",
		})
	}

	if !validators.IsValidSecretName(secretName) {
		logger.Warn.Printf("Invalid secret name format attempted from IP: %s", c.IP())
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "invalid secret name format",
		})
	}

	item, err := h.vaultClient.GetItem(secretName)
	if err != nil {
		h.aud(c, "get_secret", secretName, audit.ResultError, "not found")
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{
			"error": "secret not found",
		})
	}
	if !h.authorizeItem(c, "get_secret", item) {
		return nil
	}

	h.aud(c, "get_secret", item.Name, audit.ResultOK, "")
	return c.JSON(fiber.Map{
		"name":  item.Name,
		"value": vaultwarden.ExtractSecret(item),
	})
}

// GetItem handles GET /item/:name — returns the full decrypted item.
func (h *Handler) GetItem(c *fiber.Ctx) error {
	itemName := decodeName(c.Params("name"))

	if itemName == "" {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "item name is required",
		})
	}

	if !validators.IsValidSecretName(itemName) {
		logger.Warn.Printf("Invalid item name format attempted from IP: %s", c.IP())
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "invalid item name format",
		})
	}

	item, err := h.vaultClient.GetItem(itemName)
	if err != nil {
		h.aud(c, "get_item", itemName, audit.ResultError, "not found")
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{
			"error": "item not found",
		})
	}
	if !h.authorizeItem(c, "get_item", item) {
		return nil
	}
	h.aud(c, "get_item", item.Name, audit.ResultOK, "")

	result := fiber.Map{
		"name":        item.Name,
		"type":        item.Type,
		"username":    item.Username,
		"password":    item.Password,
		"uri":         item.URI,
		"notes":       item.Notes,
		"collections": h.vaultClient.CollectionNamesForItem(item),
	}
	if item.TOTP != "" {
		result["totp"] = item.TOTP
	}
	if len(item.Fields) > 0 {
		result["fields"] = item.Fields
	}
	if item.CardNumber != "" || item.CardholderName != "" {
		result["card"] = fiber.Map{
			"cardholderName": item.CardholderName,
			"brand":          item.CardBrand,
			"number":         item.CardNumber,
			"expMonth":       item.CardExpMonth,
			"expYear":        item.CardExpYear,
			"code":           item.CardCode,
		}
	}
	if item.SSHPrivateKey != "" || item.SSHPublicKey != "" {
		result["sshKey"] = fiber.Map{
			"privateKey":     item.SSHPrivateKey,
			"publicKey":      item.SSHPublicKey,
			"keyFingerprint": item.SSHFingerprint,
		}
	}
	if len(item.Fido2Credentials) > 0 {
		creds := make([]fiber.Map, 0, len(item.Fido2Credentials))
		for _, fc := range item.Fido2Credentials {
			creds = append(creds, fiber.Map{
				"credentialId":    fc.CredentialID,
				"keyType":         fc.KeyType,
				"keyAlgorithm":    fc.KeyAlgorithm,
				"keyCurve":        fc.KeyCurve,
				"keyValue":        fc.KeyValue,
				"rpId":            fc.RpID,
				"userHandle":      fc.UserHandle,
				"userName":        fc.UserName,
				"counter":         fc.Counter,
				"rpName":          fc.RpName,
				"userDisplayName": fc.UserDisplayName,
				"discoverable":    fc.Discoverable,
				"creationDate":    fc.CreationDate,
			})
		}
		result["fido2Credentials"] = creds
		result["has_fido2"] = true
	}

	return c.JSON(result)
}

// updateItemRequest is the JSON body for POST /item/:name. Only the provided
// (non-nil) fields are updated; everything else on the item is preserved.
type updateItemRequest struct {
	Password *string           `json:"password"`
	Username *string           `json:"username"`
	URI      *string           `json:"uri"`
	Totp     *string           `json:"totp"`
	Notes    *string           `json:"notes"`
	Name     *string           `json:"name"`
	Fields   map[string]string `json:"fields"`
	// PasskeyCounter raises the first passkey's sign counter; it may only go up.
	PasskeyCounter *uint32 `json:"passkey_counter"`
}

// UpdateItem handles POST /item/:name — re-encrypts and writes the supplied
// fields back to the vault. Auth-gated by the same API key as reads.
func (h *Handler) UpdateItem(c *fiber.Ctx) error {
	itemName := decodeName(c.Params("name"))

	if itemName == "" {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "item name is required",
		})
	}
	if !validators.IsValidSecretName(itemName) {
		logger.Warn.Printf("Invalid item name format attempted from IP: %s", c.IP())
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "invalid item name format",
		})
	}

	var req updateItemRequest
	if err := c.BodyParser(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "invalid request body",
		})
	}

	updates := map[string]string{}
	if req.Password != nil {
		updates["password"] = *req.Password
	}
	if req.Username != nil {
		updates["username"] = *req.Username
	}
	if req.URI != nil {
		updates["uri"] = *req.URI
	}
	if req.Totp != nil {
		updates["totp"] = *req.Totp
	}
	if req.Notes != nil {
		updates["notes"] = *req.Notes
	}
	if req.Name != nil {
		updates["name"] = *req.Name
	}
	if req.PasskeyCounter != nil {
		updates["passkey_counter"] = strconv.FormatUint(uint64(*req.PasskeyCounter), 10)
	}

	if len(updates) == 0 && len(req.Fields) == 0 {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "no updatable fields provided",
		})
	}

	// Authorize against the existing item's collections before mutating.
	existing, err := h.vaultClient.GetItem(itemName)
	if err != nil {
		h.aud(c, "update_item", itemName, audit.ResultError, "not found")
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "item not found"})
	}
	if !h.authorizeItem(c, "update_item", existing) {
		return nil
	}

	item, err := h.vaultClient.UpdateItemFields(itemName, updates, req.Fields)
	if err != nil {
		logger.Error.Printf("Failed to update item (requested by IP: %s): %v", c.IP(), err)
		h.aud(c, "update_item", itemName, audit.ResultError, err.Error())
		return c.Status(fiber.StatusBadGateway).JSON(fiber.Map{
			"error": "failed to update item",
		})
	}

	// Log the change without leaking secret values.
	changed := make([]string, 0, len(updates)+len(req.Fields))
	for k := range updates {
		changed = append(changed, k)
	}
	for k := range req.Fields {
		changed = append(changed, "field:"+k)
	}
	logger.Info.Printf("Vault item updated (%d field(s): %v) by IP %s", len(changed), changed, c.IP())
	h.aud(c, "update_item", item.Name, audit.ResultOK, strings.Join(changed, ","))

	return c.JSON(fiber.Map{
		"name":    item.Name,
		"type":    item.Type,
		"updated": changed,
	})
}

// GetTOTP handles GET /totp/:name — computes the current TOTP code for a login
// item that has a TOTP seed configured.
func (h *Handler) GetTOTP(c *fiber.Ctx) error {
	itemName := decodeName(c.Params("name"))
	if itemName == "" || !validators.IsValidSecretName(itemName) {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "invalid item name",
		})
	}

	item, err := h.vaultClient.GetItem(itemName)
	if err != nil {
		h.aud(c, "get_totp", itemName, audit.ResultError, "not found")
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "item not found"})
	}
	if !h.authorizeItem(c, "get_totp", item) {
		return nil
	}
	if item.TOTP == "" {
		h.aud(c, "get_totp", item.Name, audit.ResultError, "no totp")
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "item has no TOTP configured"})
	}

	code, remaining, err := totp.Now(item.TOTP)
	if err != nil {
		h.aud(c, "get_totp", item.Name, audit.ResultError, "compute failed")
		return c.Status(fiber.StatusUnprocessableEntity).JSON(fiber.Map{
			"error": "failed to compute TOTP: " + err.Error(),
		})
	}

	h.aud(c, "get_totp", item.Name, audit.ResultOK, "")
	return c.JSON(fiber.Map{
		"name":              item.Name,
		"code":              code,
		"seconds_remaining": remaining,
	})
}

// createItemRequest is the JSON body for POST /items. Name is required; all
// other fields are optional. A target org collection may be named via
// "collection" (resolved by name) or supplied explicitly via "organizationId"
// + "collectionIds". With none of these, the item lands in the service
// account's personal vault.
type createItemRequest struct {
	Name           string            `json:"name"`
	Type           int               `json:"type"`
	Username       string            `json:"username"`
	Password       string            `json:"password"`
	URI            string            `json:"uri"`
	Totp           string            `json:"totp"`
	Notes          string            `json:"notes"`
	Fields         map[string]string `json:"fields"`
	Collection     string            `json:"collection"`
	OrganizationID string            `json:"organizationId"`
	CollectionIDs  []string          `json:"collectionIds"`
}

// CreateItem handles POST /items — encrypts and creates a new vault item.
func (h *Handler) CreateItem(c *fiber.Ctx) error {
	var req createItemRequest
	if err := c.BodyParser(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "invalid request body",
		})
	}

	if req.Name == "" {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "item name is required",
		})
	}
	if !validators.IsValidSecretName(req.Name) {
		logger.Warn.Printf("Invalid item name format attempted from IP: %s", c.IP())
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "invalid item name format",
		})
	}

	orgID := req.OrganizationID
	collectionIDs := req.CollectionIDs

	// Resolve a named collection to org + collection IDs.
	if req.Collection != "" {
		resolvedOrg, colID, err := h.vaultClient.ResolveCollection(req.Collection)
		if err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
				"error": err.Error(),
			})
		}
		orgID = resolvedOrg
		collectionIDs = []string{colID}
	}

	// Enforce collection scope on the create target.
	if key := auth.KeyFromCtx(c); key != nil {
		var targetCols []string
		if req.Collection != "" {
			targetCols = []string{req.Collection}
		}
		if !key.AllowsItem(targetCols) {
			h.aud(c, "create_item", req.Name, audit.ResultDenied, "collection scope")
			return c.Status(fiber.StatusForbidden).JSON(fiber.Map{
				"error": "key not permitted to create in that collection",
			})
		}
	}

	item, err := h.vaultClient.CreateItem(vaultwarden.CipherSpec{
		Name:           req.Name,
		Type:           req.Type,
		Username:       req.Username,
		Password:       req.Password,
		URI:            req.URI,
		Totp:           req.Totp,
		Notes:          req.Notes,
		Fields:         req.Fields,
		OrganizationID: orgID,
		CollectionIDs:  collectionIDs,
	})
	if err != nil {
		logger.Error.Printf("Failed to create item (requested by IP: %s): %v", c.IP(), err)
		h.aud(c, "create_item", req.Name, audit.ResultError, err.Error())
		return c.Status(fiber.StatusBadGateway).JSON(fiber.Map{
			"error": "failed to create item: " + err.Error(),
		})
	}

	logger.Info.Printf("Vault item created (%q, type %d) by IP %s", item.Name, item.Type, c.IP())
	h.aud(c, "create_item", item.Name, audit.ResultOK, req.Collection)
	return c.Status(fiber.StatusCreated).JSON(fiber.Map{
		"name":    item.Name,
		"type":    item.Type,
		"id":      item.ID,
		"created": true,
	})
}

// DeleteItem handles DELETE /item/:name — deletes a vault item. By default the
// item is moved to the trash (recoverable); pass ?hard=true to permanently
// delete it.
func (h *Handler) DeleteItem(c *fiber.Ctx) error {
	itemName := decodeName(c.Params("name"))

	if itemName == "" {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "item name is required",
		})
	}
	if !validators.IsValidSecretName(itemName) {
		logger.Warn.Printf("Invalid item name format attempted from IP: %s", c.IP())
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "invalid item name format",
		})
	}

	hard := c.Query("hard") == "true"

	// Authorize against the item's collections before deleting.
	existing, err := h.vaultClient.GetItem(itemName)
	if err != nil {
		h.aud(c, "delete_item", itemName, audit.ResultError, "not found")
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "item not found"})
	}
	if !h.authorizeItem(c, "delete_item", existing) {
		return nil
	}

	item, err := h.vaultClient.DeleteItem(itemName, !hard)
	if err != nil {
		logger.Error.Printf("Failed to delete item (requested by IP: %s): %v", c.IP(), err)
		h.aud(c, "delete_item", itemName, audit.ResultError, err.Error())
		return c.Status(fiber.StatusBadGateway).JSON(fiber.Map{
			"error": "failed to delete item: " + err.Error(),
		})
	}

	mode := "soft"
	if hard {
		mode = "hard"
	}
	logger.Info.Printf("Vault item deleted (%q, %s) by IP %s", item.Name, mode, c.IP())
	h.aud(c, "delete_item", item.Name, audit.ResultOK, mode)
	return c.JSON(fiber.Map{
		"name":    item.Name,
		"type":    item.Type,
		"deleted": true,
		"hard":    hard,
	})
}

// RestoreItem handles POST /item/:name/restore — restores a trashed item.
func (h *Handler) RestoreItem(c *fiber.Ctx) error {
	itemName := decodeName(c.Params("name"))
	if itemName == "" || !validators.IsValidSecretName(itemName) {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "invalid item name",
		})
	}

	// Authorize against the trashed item's collections.
	existing, err := h.vaultClient.GetItemAny(itemName)
	if err != nil {
		h.aud(c, "restore_item", itemName, audit.ResultError, "not found")
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "item not found"})
	}
	if !h.authorizeItem(c, "restore_item", existing) {
		return nil
	}

	item, err := h.vaultClient.RestoreItem(itemName)
	if err != nil {
		h.aud(c, "restore_item", itemName, audit.ResultError, err.Error())
		return c.Status(fiber.StatusBadGateway).JSON(fiber.Map{
			"error": "failed to restore item: " + err.Error(),
		})
	}

	h.aud(c, "restore_item", item.Name, audit.ResultOK, "")
	return c.JSON(fiber.Map{
		"name":     item.Name,
		"type":     item.Type,
		"restored": true,
	})
}

// ListItems handles GET /items — returns names and types (no secrets), filtered
// to the calling key's allowed collections.
func (h *Handler) ListItems(c *fiber.Ctx) error {
	items := h.vaultClient.ListItems()
	return c.JSON(h.filterByScope(c, items))
}

// filterByScope removes items the calling key may not access (collection scope).
func (h *Handler) filterByScope(c *fiber.Ctx, items []vaultwarden.ItemSummary) []vaultwarden.ItemSummary {
	key := auth.KeyFromCtx(c)
	if key == nil {
		return nil
	}
	out := make([]vaultwarden.ItemSummary, 0, len(items))
	for _, s := range items {
		if key.AllowsItem(s.Collections) {
			out = append(out, s)
		}
	}
	return out
}

// ListCollections handles GET /collections — returns org collection names + ids,
// narrowed to the ones the calling key is scoped to.
func (h *Handler) ListCollections(c *fiber.Ctx) error {
	key := auth.KeyFromCtx(c)
	if key == nil {
		return c.JSON([]vaultwarden.CollectionInfo{})
	}
	all := h.vaultClient.Collections()
	out := make([]vaultwarden.CollectionInfo, 0, len(all))
	for _, col := range all {
		if key.AllowsItem([]string{col.Name}) {
			out = append(out, col)
		}
	}
	return c.JSON(out)
}

// generateRequest is the body for POST /generate.
type generateRequest struct {
	Mode       string `json:"mode"`       // "passphrase" (default) or "random"
	Words      int    `json:"words"`      // passphrase: word count
	Separator  string `json:"separator"`  // passphrase: word separator
	Digits     int    `json:"digits"`     // passphrase: trailing digits / random: include digits
	Length     int    `json:"length"`     // random: length
	Upper      bool   `json:"upper"`      // random: include uppercase
	Lower      bool   `json:"lower"`      // random: include lowercase
	Symbols    bool   `json:"symbols"`    // random: include symbols
	Capitalize *bool  `json:"capitalize"` // passphrase: capitalize words (default true)
}

// Generate handles POST /generate — returns a generated password/passphrase.
// It never touches the vault, so it requires only the read scope.
func (h *Handler) Generate(c *fiber.Ctx) error {
	var req generateRequest
	if err := c.BodyParser(&req); err != nil {
		// An empty body is fine — use defaults.
		req = generateRequest{}
	}

	var (
		out string
		err error
	)
	switch strings.ToLower(req.Mode) {
	case "random":
		out, err = passgen.Random(passgen.RandomOptions{
			Length:  req.Length,
			Upper:   req.Upper,
			Lower:   req.Lower,
			Digits:  req.Digits > 0,
			Symbols: req.Symbols,
		})
	default: // passphrase
		cap := true
		if req.Capitalize != nil {
			cap = *req.Capitalize
		}
		digits := req.Digits
		if digits == 0 {
			digits = 2
		}
		out, err = passgen.Passphrase(passgen.PassphraseOptions{
			Words:      req.Words,
			Separator:  req.Separator,
			Digits:     digits,
			Capitalize: cap,
		})
	}
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error": "generation failed: " + err.Error(),
		})
	}

	h.aud(c, "generate", "", audit.ResultOK, req.Mode)
	return c.JSON(fiber.Map{"password": out})
}

// setCollectionsRequest is the body for POST /item/:name/collections.
type setCollectionsRequest struct {
	Collections []string `json:"collections"` // collection names
}

// SetItemCollections handles POST /item/:name/collections — assigns an org
// item to the named collections (move/assign within its organization).
func (h *Handler) SetItemCollections(c *fiber.Ctx) error {
	itemName := decodeName(c.Params("name"))
	if itemName == "" || !validators.IsValidSecretName(itemName) {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid item name"})
	}

	var req setCollectionsRequest
	if err := c.BodyParser(&req); err != nil || len(req.Collections) == 0 {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "at least one collection name is required",
		})
	}

	// Authorize against the item's current collections.
	item, err := h.vaultClient.GetItem(itemName)
	if err != nil {
		h.aud(c, "set_collections", itemName, audit.ResultError, "not found")
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "item not found"})
	}
	if !h.authorizeItem(c, "set_collections", item) {
		return nil
	}
	// The calling key must also be allowed in every target collection.
	if key := auth.KeyFromCtx(c); key != nil && !key.AllowsItem(req.Collections) {
		h.aud(c, "set_collections", itemName, audit.ResultDenied, "target scope")
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{
			"error": "key not permitted for one of the target collections",
		})
	}

	updated, err := h.vaultClient.SetItemCollections(itemName, req.Collections)
	if err != nil {
		h.aud(c, "set_collections", itemName, audit.ResultError, err.Error())
		return c.Status(fiber.StatusBadGateway).JSON(fiber.Map{
			"error": "failed to set collections: " + err.Error(),
		})
	}

	h.aud(c, "set_collections", itemName, audit.ResultOK, strings.Join(req.Collections, ","))
	return c.JSON(fiber.Map{
		"name":        updated.Name,
		"type":        updated.Type,
		"collections": req.Collections,
	})
}

// SearchItems handles GET /search?q=keyword&uri=domain — returns ranked
// candidate items (no secrets), scored by name and URI match, filtered to the
// calling key's allowed collections. At least one of q or uri is required.
func (h *Handler) SearchItems(c *fiber.Ctx) error {
	query := c.Query("q")
	uri := c.Query("uri")
	if query == "" && uri == "" {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "query parameter 'q' or 'uri' is required",
		})
	}

	results := h.vaultClient.SearchRanked(query, uri)

	// Collection-scope filtering.
	key := auth.KeyFromCtx(c)
	out := make([]vaultwarden.ScoredItem, 0, len(results))
	for _, r := range results {
		if key != nil && key.AllowsItem(r.Collections) {
			out = append(out, r)
		}
	}
	return c.JSON(out)
}

// RefreshCache handles POST /refresh.
func (h *Handler) RefreshCache(c *fiber.Ctx) error {
	h.vaultClient.ClearCache()

	logger.Info.Println("Cache refresh requested")
	return c.JSON(fiber.Map{
		"status":  "ok",
		"message": "cache cleared successfully",
	})
}
