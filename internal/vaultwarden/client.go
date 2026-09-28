// Package vaultwarden provides a production-ready client for retrieving secrets
// from Vaultwarden using native Go HTTP and crypto (no CLI dependency).
package vaultwarden

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Turbootzz/vaultwarden-api/pkg/logger"
)

// Client manages vault access, caching, and background sync.
type Client struct {
	api       *APIClient
	cacheTTL  time.Duration
	syncEvery time.Duration

	mu    sync.RWMutex
	items map[string]DecryptedItem // keyed by lowercase name
	byID  map[string]DecryptedItem // keyed by ID

	stopSync chan struct{}
}

// NewClient creates a new vault client backed by the native API client.
func NewClient(api *APIClient, cacheTTL, syncInterval time.Duration) *Client {
	return &Client{
		api:       api,
		cacheTTL:  cacheTTL,
		syncEvery: syncInterval,
		items:     make(map[string]DecryptedItem),
		byID:      make(map[string]DecryptedItem),
		stopSync:  make(chan struct{}),
	}
}

// Initialize authenticates and performs the initial vault sync.
func (c *Client) Initialize() error {
	if err := c.api.Authenticate(); err != nil {
		return fmt.Errorf("authenticate: %w", err)
	}

	if err := c.syncVault(); err != nil {
		return fmt.Errorf("initial sync: %w", err)
	}

	// Start background sync.
	go c.backgroundSync()

	return nil
}

// GetSecret retrieves a decrypted secret by name.
// It searches by exact name (case-insensitive), then falls back to partial match.
func (c *Client) GetSecret(name string) (string, error) {
	if name == "" {
		return "", fmt.Errorf("secret name cannot be empty")
	}

	c.mu.RLock()
	defer c.mu.RUnlock()

	key := strings.ToLower(name)

	// Exact match (skip trashed items).
	if item, ok := c.items[key]; ok && !item.Deleted {
		return extractSecret(item), nil
	}

	// Partial match (search).
	for _, item := range c.items {
		if item.Deleted {
			continue
		}
		if strings.Contains(strings.ToLower(item.Name), key) {
			logger.Debug.Printf("Partial match found for secret lookup")
			return extractSecret(item), nil
		}
	}

	return "", fmt.Errorf("secret not found")
}

// GetItem retrieves a full decrypted item by name (exact, case-insensitive).
// Returns all fields: name, username, password, uri, notes, custom fields.
func (c *Client) GetItem(name string) (DecryptedItem, error) {
	if name == "" {
		return DecryptedItem{}, fmt.Errorf("item name cannot be empty")
	}

	return c.getItem(name, false)
}

// GetItemAny is like GetItem but also returns trashed (soft-deleted) items.
// Used for restore.
func (c *Client) GetItemAny(name string) (DecryptedItem, error) {
	return c.getItem(name, true)
}

func (c *Client) getItem(name string, includeDeleted bool) (DecryptedItem, error) {
	if name == "" {
		return DecryptedItem{}, fmt.Errorf("item name cannot be empty")
	}

	c.mu.RLock()
	defer c.mu.RUnlock()

	key := strings.ToLower(name)

	if item, ok := c.items[key]; ok && (includeDeleted || !item.Deleted) {
		return item, nil
	}

	for _, item := range c.items {
		if !includeDeleted && item.Deleted {
			continue
		}
		if strings.Contains(strings.ToLower(item.Name), key) {
			return item, nil
		}
	}

	return DecryptedItem{}, fmt.Errorf("item not found: %s", name)
}

// ItemSummary is a non-secret view of a vault item for listing. Collections
// carries the item's org collection names so callers can reason about scope
// without a follow-up fetch per item; it is empty for personal-vault items.
type ItemSummary struct {
	Name        string   `json:"name"`
	Type        int      `json:"type"`
	ID          string   `json:"id"`
	Collections []string `json:"collections"`
	HasFido2    bool     `json:"has_fido2"`
}

// ListItems returns a summary of all items (names, types and collections, no
// secrets).
func (c *Client) ListItems() []ItemSummary {
	c.mu.RLock()
	defer c.mu.RUnlock()

	byID := c.collectionsByID()
	result := make([]ItemSummary, 0, len(c.items))
	for _, item := range c.items {
		if item.Deleted {
			continue
		}
		result = append(result, ItemSummary{
			Name:        item.Name,
			Type:        item.Type,
			ID:          item.ID,
			Collections: collectionNames(byID, item),
			HasFido2:    len(item.Fido2Credentials) > 0,
		})
	}
	return result
}

// SearchItems returns summaries of all items whose name contains the query (case-insensitive).
func (c *Client) SearchItems(query string) []ItemSummary {
	c.mu.RLock()
	defer c.mu.RUnlock()

	byID := c.collectionsByID()
	q := strings.ToLower(query)
	var results []ItemSummary
	for _, item := range c.items {
		if item.Deleted {
			continue
		}
		if strings.Contains(strings.ToLower(item.Name), q) {
			results = append(results, ItemSummary{
				Name:        item.Name,
				Type:        item.Type,
				ID:          item.ID,
				Collections: collectionNames(byID, item),
				HasFido2:    len(item.Fido2Credentials) > 0,
			})
		}
	}
	return results
}

// ScoredItem is a search result with a relevance score and match reason.
type ScoredItem struct {
	Name        string   `json:"name"`
	Type        int      `json:"type"`
	ID          string   `json:"id"`
	Score       int      `json:"score"`
	Reason      string   `json:"reason"`
	Collections []string `json:"collections"`
}

// SearchRanked returns ranked candidate items for a free-text query and/or a
// target URI/domain. Scoring (highest wins): exact name 100, name prefix 80,
// name substring 60; URI host exact 75, URI host suffix 55, URI substring 40.
// Results are sorted by score descending then name. Trashed items are skipped.
func (c *Client) SearchRanked(query, uri string) []ScoredItem {
	c.mu.RLock()
	defer c.mu.RUnlock()

	byID := c.collectionsByID()
	q := strings.ToLower(strings.TrimSpace(query))
	host := hostFromURI(uri)

	var results []ScoredItem
	for _, item := range c.items {
		if item.Deleted {
			continue
		}
		name := strings.ToLower(item.Name)
		score := 0
		reason := ""

		if q != "" {
			switch {
			case name == q:
				score, reason = 100, "name exact"
			case strings.HasPrefix(name, q):
				score, reason = 80, "name prefix"
			case strings.Contains(name, q):
				score, reason = 60, "name contains"
			}
		}

		if host != "" && item.URI != "" {
			ih := hostFromURI(item.URI)
			uScore, uReason := 0, ""
			switch {
			case ih == host:
				uScore, uReason = 75, "uri host"
			case ih != "" && (strings.HasSuffix(ih, "."+host) || strings.HasSuffix(host, "."+ih)):
				uScore, uReason = 55, "uri host suffix"
			case strings.Contains(strings.ToLower(item.URI), host):
				uScore, uReason = 40, "uri contains"
			}
			if uScore > score {
				score, reason = uScore, uReason
			}
		}

		// With neither query nor uri, return everything (score 0).
		if q == "" && host == "" {
			score, reason = 1, "all"
		}

		if score > 0 {
			results = append(results, ScoredItem{
				Name: item.Name, Type: item.Type, ID: item.ID, Score: score, Reason: reason,
				Collections: collectionNames(byID, item),
			})
		}
	}

	sort.Slice(results, func(i, j int) bool {
		if results[i].Score != results[j].Score {
			return results[i].Score > results[j].Score
		}
		return results[i].Name < results[j].Name
	})
	return results
}

// hostFromURI extracts a lowercase host from a URI or bare domain string.
func hostFromURI(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return ""
	}
	host := u.Host
	if i := strings.IndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	return strings.TrimPrefix(host, "www.")
}

// UpdateItem re-encrypts and writes the given login fields of an existing item
// (looked up by exact or partial name), then re-syncs so the cache reflects
// the change. Returns the refreshed item.
func (c *Client) UpdateItem(name string, updates map[string]string) (DecryptedItem, error) {
	return c.UpdateItemFields(name, updates, nil)
}

// UpdateItemFields is UpdateItem plus a custom-field merge. customFields
// replaces existing fields by name and appends names that are not on the item.
// Pass nil to leave custom fields untouched.
func (c *Client) UpdateItemFields(name string, updates map[string]string, customFields map[string]string) (DecryptedItem, error) {
	item, err := c.GetItem(name)
	if err != nil {
		return DecryptedItem{}, err
	}

	if err := c.api.UpdateCipherFields(item.ID, updates, customFields); err != nil {
		return DecryptedItem{}, err
	}

	if err := c.syncVault(); err != nil {
		logger.Warn.Printf("post-update vault sync failed: %v", err)
	}

	return c.GetItem(name)
}

// itemExists reports whether an item with the given name already exists
// (exact, case-insensitive match).
func (c *Client) itemExists(name string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	_, ok := c.items[strings.ToLower(name)]
	return ok
}

// ResolveCollection finds an org collection by name (exact, case-insensitive),
// returning its organization ID and collection ID. Returns an error listing
// the available collections if no match is found.
func (c *Client) ResolveCollection(name string) (orgID, colID string, err error) {
	cols := c.api.Collections()
	for _, col := range cols {
		if strings.EqualFold(col.Name, name) {
			return col.OrganizationID, col.ID, nil
		}
	}
	available := make([]string, 0, len(cols))
	for _, col := range cols {
		available = append(available, col.Name)
	}
	return "", "", fmt.Errorf("collection not found: %q (available: %s)", name, strings.Join(available, ", "))
}

// Collections returns the cached org collections (name + ids, no secrets).
func (c *Client) Collections() []CollectionInfo {
	return c.api.Collections()
}

// collectionsByID snapshots the collection id→name index once, so bulk callers
// (list, search) resolve names in O(1) per item instead of rebuilding the map.
func (c *Client) collectionsByID() map[string]string {
	cols := c.api.Collections()
	byID := make(map[string]string, len(cols))
	for _, col := range cols {
		byID[col.ID] = col.Name
	}
	return byID
}

// collectionNames maps one item's collection IDs to names against a prebuilt
// index. Returns nil for personal-vault items (no collections).
func collectionNames(byID map[string]string, item DecryptedItem) []string {
	if len(item.CollectionIDs) == 0 {
		return nil
	}
	names := make([]string, 0, len(item.CollectionIDs))
	for _, id := range item.CollectionIDs {
		if name, ok := byID[id]; ok {
			names = append(names, name)
		}
	}
	return names
}

// CollectionNamesForItem maps an item's collection IDs to their names. Returns
// an empty slice for personal-vault items (no collections).
func (c *Client) CollectionNamesForItem(item DecryptedItem) []string {
	return collectionNames(c.collectionsByID(), item)
}

// CreateItem creates a new vault item, then re-syncs so the cache reflects it.
// Returns the newly created item. Fails if an item with the same name already
// exists (names are expected to be unique).
func (c *Client) CreateItem(spec CipherSpec) (DecryptedItem, error) {
	if c.itemExists(spec.Name) {
		return DecryptedItem{}, fmt.Errorf("item already exists: %s", spec.Name)
	}

	if _, err := c.api.CreateCipher(spec); err != nil {
		return DecryptedItem{}, err
	}

	if err := c.syncVault(); err != nil {
		logger.Warn.Printf("post-create vault sync failed: %v", err)
	}

	return c.GetItem(spec.Name)
}

// DeleteItem deletes a vault item (looked up by exact or partial name), then
// re-syncs the cache. When soft is true the item is moved to the trash
// (recoverable via RestoreItem); otherwise it is permanently deleted.
func (c *Client) DeleteItem(name string, soft bool) (DecryptedItem, error) {
	item, err := c.GetItem(name)
	if err != nil {
		return DecryptedItem{}, err
	}

	if soft {
		err = c.api.SoftDeleteCipher(item.ID)
	} else {
		err = c.api.DeleteCipher(item.ID)
	}
	if err != nil {
		return DecryptedItem{}, err
	}

	if err := c.syncVault(); err != nil {
		logger.Warn.Printf("post-delete vault sync failed: %v", err)
	}

	return item, nil
}

// RestoreItem restores a soft-deleted (trashed) item by name, then re-syncs.
func (c *Client) RestoreItem(name string) (DecryptedItem, error) {
	item, err := c.GetItemAny(name)
	if err != nil {
		return DecryptedItem{}, err
	}
	if !item.Deleted {
		return DecryptedItem{}, fmt.Errorf("item is not deleted: %s", name)
	}

	if err := c.api.RestoreCipher(item.ID); err != nil {
		return DecryptedItem{}, err
	}

	if err := c.syncVault(); err != nil {
		logger.Warn.Printf("post-restore vault sync failed: %v", err)
	}

	return c.GetItem(name)
}

// SetItemCollections assigns an org item to the named collections (move/assign
// within its organization), then re-syncs. Returns the refreshed item. Personal
// items (no org) cannot be assigned to collections via this path.
func (c *Client) SetItemCollections(name string, collectionNames []string) (DecryptedItem, error) {
	item, err := c.GetItem(name)
	if err != nil {
		return DecryptedItem{}, err
	}
	if len(item.CollectionIDs) == 0 {
		return DecryptedItem{}, fmt.Errorf("item %q is in the personal vault; moving personal items into a collection (share) is not yet supported", name)
	}

	colIDs := make([]string, 0, len(collectionNames))
	for _, n := range collectionNames {
		_, id, err := c.ResolveCollection(n)
		if err != nil {
			return DecryptedItem{}, err
		}
		colIDs = append(colIDs, id)
	}

	if err := c.api.SetCipherCollections(item.ID, colIDs); err != nil {
		return DecryptedItem{}, err
	}
	if err := c.syncVault(); err != nil {
		logger.Warn.Printf("post-collections sync failed: %v", err)
	}
	return c.GetItem(name)
}

// ClearCache triggers a fresh vault sync.
func (c *Client) ClearCache() {
	if err := c.syncVault(); err != nil {
		logger.Error.Printf("Cache refresh sync failed: %v", err)
	}
}

// Stop stops the background sync goroutine.
func (c *Client) Stop() {
	close(c.stopSync)
}

// indexItems builds the name and id indexes. Name is unique in the lookup
// map, so a trashed cipher that shares a live item's name must not win —
// otherwise GET /item/:name 404s while the Bitwarden app still shows the live
// copy (a delete-and-recreate is the case that taught this).
func indexItems(items []DecryptedItem) (byName, byID map[string]DecryptedItem) {
	byName = make(map[string]DecryptedItem, len(items))
	byID = make(map[string]DecryptedItem, len(items))
	for _, item := range items {
		key := strings.ToLower(item.Name)
		if existing, ok := byName[key]; ok {
			if existing.Deleted && !item.Deleted {
				byName[key] = item
				logger.Warn.Printf("vault name collision %q: keeping live over trash", item.Name)
			} else if !existing.Deleted && item.Deleted {
				logger.Warn.Printf("vault name collision %q: keeping live over trash", item.Name)
			} else {
				byName[key] = item
				logger.Warn.Printf("vault name collision %q: last-write wins (deleted=%v)", item.Name, item.Deleted)
			}
		} else {
			byName[key] = item
		}
		byID[item.ID] = item
	}
	return byName, byID
}

// syncVault fetches and decrypts all items from the vault.
func (c *Client) syncVault() error {
	items, err := c.api.Sync()
	if err != nil {
		return err
	}

	newItems, newByID := indexItems(items)

	c.mu.Lock()
	c.items = newItems
	c.byID = newByID
	c.mu.Unlock()

	return nil
}

// backgroundSync periodically syncs the vault to pick up changes.
func (c *Client) backgroundSync() {
	ticker := time.NewTicker(c.syncEvery)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			if err := c.syncVault(); err != nil {
				logger.Warn.Printf("Background sync failed: %v", err)
			} else {
				logger.Debug.Println("Background vault sync completed")
			}
		case <-c.stopSync:
			logger.Info.Println("Background sync stopped")
			return
		}
	}
}

// ExtractSecret returns the most relevant secret value from a decrypted item
// (exported wrapper around extractSecret).
func ExtractSecret(item DecryptedItem) string {
	return extractSecret(item)
}

// extractSecret extracts the most relevant secret value from a decrypted item.
// For cards: returns card number. For logins: password > named fields > notes > first field.
func extractSecret(item DecryptedItem) string {
	if item.Type == CipherTypeCard && item.CardNumber != "" {
		return item.CardNumber
	}

	if item.Type == CipherTypeSSHKey && item.SSHPrivateKey != "" {
		return item.SSHPrivateKey
	}

	if item.Password != "" {
		return item.Password
	}

	for _, name := range []string{"value", "secret", "api_key", "apikey", "token"} {
		if v, ok := item.Fields[name]; ok && v != "" {
			return v
		}
	}

	if item.Notes != "" {
		return item.Notes
	}

	for _, v := range item.Fields {
		if v != "" {
			return v
		}
	}

	return ""
}
