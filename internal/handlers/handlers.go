// Package handlers provides HTTP request handlers for the API.
package handlers

import (
	"net/url"

	"github.com/gofiber/fiber/v2"
	"github.com/Turbootzz/vaultwarden-api/internal/validators"
	"github.com/Turbootzz/vaultwarden-api/internal/vaultwarden"
	"github.com/Turbootzz/vaultwarden-api/pkg/logger"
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
}

// NewHandler creates a new handler instance.
func NewHandler(vaultClient *vaultwarden.Client) *Handler {
	return &Handler{
		vaultClient: vaultClient,
	}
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

	value, err := h.vaultClient.GetSecret(secretName)
	if err != nil {
		logger.Error.Printf("Failed to fetch secret (requested by IP: %s)", c.IP())
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{
			"error": "secret not found",
		})
	}

	return c.JSON(fiber.Map{
		"name":  secretName,
		"value": value,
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
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{
			"error": "item not found",
		})
	}

	result := fiber.Map{
		"name":     item.Name,
		"type":     item.Type,
		"username": item.Username,
		"password": item.Password,
		"uri":      item.URI,
		"notes":    item.Notes,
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

	return c.JSON(result)
}

// updateItemRequest is the JSON body for POST /item/:name. Only the provided
// (non-nil) fields are updated; everything else on the item is preserved.
type updateItemRequest struct {
	Password *string `json:"password"`
	Username *string `json:"username"`
	URI      *string `json:"uri"`
	Totp     *string `json:"totp"`
	Notes    *string `json:"notes"`
	Name     *string `json:"name"`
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

	if len(updates) == 0 {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "no updatable fields provided",
		})
	}

	item, err := h.vaultClient.UpdateItem(itemName, updates)
	if err != nil {
		logger.Error.Printf("Failed to update item (requested by IP: %s): %v", c.IP(), err)
		return c.Status(fiber.StatusBadGateway).JSON(fiber.Map{
			"error": "failed to update item",
		})
	}

	// Log the change without leaking secret values.
	changed := make([]string, 0, len(updates))
	for k := range updates {
		changed = append(changed, k)
	}
	logger.Info.Printf("Vault item updated (%d field(s): %v) by IP %s", len(changed), changed, c.IP())

	return c.JSON(fiber.Map{
		"name":    item.Name,
		"type":    item.Type,
		"updated": changed,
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
		return c.Status(fiber.StatusBadGateway).JSON(fiber.Map{
			"error": "failed to create item: " + err.Error(),
		})
	}

	logger.Info.Printf("Vault item created (%q, type %d) by IP %s", item.Name, item.Type, c.IP())
	return c.Status(fiber.StatusCreated).JSON(fiber.Map{
		"name":    item.Name,
		"type":    item.Type,
		"id":      item.ID,
		"created": true,
	})
}

// DeleteItem handles DELETE /item/:name — permanently deletes a vault item.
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

	item, err := h.vaultClient.DeleteItem(itemName)
	if err != nil {
		logger.Error.Printf("Failed to delete item (requested by IP: %s): %v", c.IP(), err)
		return c.Status(fiber.StatusBadGateway).JSON(fiber.Map{
			"error": "failed to delete item: " + err.Error(),
		})
	}

	logger.Info.Printf("Vault item deleted (%q) by IP %s", item.Name, c.IP())
	return c.JSON(fiber.Map{
		"name":    item.Name,
		"type":    item.Type,
		"deleted": true,
	})
}

// ListItems handles GET /items — returns names and types (no secrets).
func (h *Handler) ListItems(c *fiber.Ctx) error {
	items := h.vaultClient.ListItems()
	return c.JSON(items)
}

// ListCollections handles GET /collections — returns org collection names + ids.
func (h *Handler) ListCollections(c *fiber.Ctx) error {
	return c.JSON(h.vaultClient.Collections())
}

// SearchItems handles GET /search?q=keyword — returns matching items by keyword (no secrets).
func (h *Handler) SearchItems(c *fiber.Ctx) error {
	query := c.Query("q")
	if query == "" {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "query parameter 'q' is required",
		})
	}

	items := h.vaultClient.SearchItems(query)
	return c.JSON(items)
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
