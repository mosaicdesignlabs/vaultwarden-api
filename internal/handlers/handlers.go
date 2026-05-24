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

	return c.JSON(result)
}

// ListItems handles GET /items — returns names and types (no secrets).
func (h *Handler) ListItems(c *fiber.Ctx) error {
	items := h.vaultClient.ListItems()
	return c.JSON(items)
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
