// Package auth provides scoped API-key authentication middleware.
package auth

import (
	"strings"

	"github.com/gofiber/fiber/v2"
	"github.com/Turbootzz/vaultwarden-api/internal/apikeys"
	"github.com/Turbootzz/vaultwarden-api/pkg/logger"
)

// LocalsKey is the Fiber locals key under which the authenticated *apikeys.Key
// is stored for downstream handlers.
const LocalsKey = "apikey"

// Middleware authenticates the request against the key store and stashes the
// resolved key in c.Locals(LocalsKey) for scope checks in handlers.
func Middleware(store *apikeys.Store) fiber.Handler {
	return func(c *fiber.Ctx) error {
		authHeader := c.Get("Authorization")
		if authHeader == "" {
			logger.Warn.Println("Missing Authorization header")
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
				"error": "missing authorization header",
			})
		}

		parts := strings.SplitN(authHeader, " ", 2)
		if len(parts) != 2 || strings.ToLower(parts[0]) != "bearer" {
			logger.Warn.Println("Invalid Authorization header format")
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
				"error": "invalid authorization header format",
			})
		}

		key, ok := store.Resolve(parts[1])
		if !ok {
			logger.Warn.Printf("Invalid API key from IP: %s", c.IP())
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
				"error": "invalid api key",
			})
		}

		c.Locals(LocalsKey, key)
		return c.Next()
	}
}

// KeyFromCtx returns the authenticated key, or nil if none is present.
func KeyFromCtx(c *fiber.Ctx) *apikeys.Key {
	if v, ok := c.Locals(LocalsKey).(*apikeys.Key); ok {
		return v
	}
	return nil
}

// RequireScope returns middleware that rejects requests whose key lacks the
// given scope.
func RequireScope(scope string) fiber.Handler {
	return func(c *fiber.Ctx) error {
		key := KeyFromCtx(c)
		if key == nil || !key.HasScope(scope) {
			name := "unknown"
			if key != nil {
				name = key.Name
			}
			logger.Warn.Printf("Key %q denied (missing scope %q) from IP %s", name, scope, c.IP())
			return c.Status(fiber.StatusForbidden).JSON(fiber.Map{
				"error": "insufficient scope: " + scope + " required",
			})
		}
		return c.Next()
	}
}
