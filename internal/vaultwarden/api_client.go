package vaultwarden

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Turbootzz/vaultwarden-api/pkg/logger"
	"github.com/google/uuid"
)

// PreloginResponse contains the KDF parameters from the server.
type PreloginResponse struct {
	KDF            int  `json:"kdf"`
	KDFIterations  int  `json:"kdfIterations"`
	KDFMemory      *int `json:"kdfMemory"`
	KDFParallelism *int `json:"kdfParallelism"`
}

// TokenResponse is returned by the /identity/connect/token endpoint.
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	ExpiresIn    int    `json:"expires_in"`
	TokenType    string `json:"token_type"`
	RefreshToken string `json:"refresh_token"`
	Key          string `json:"Key"`
	PrivateKey   string `json:"PrivateKey"`
}

// SyncResponse contains the full vault sync data.
type SyncResponse struct {
	Profile     SyncProfile      `json:"profile"`
	Ciphers     []SyncCipher     `json:"ciphers"`
	Collections []SyncCollection `json:"collections"`
}

// SyncCollection represents an organization collection from the sync response.
// The collection name is encrypted with the owning organization's key.
type SyncCollection struct {
	ID             string `json:"id"`
	OrganizationID string `json:"organizationId"`
	Name           string `json:"name"`
}

// CollectionInfo is a decrypted, non-secret view of an org collection.
type CollectionInfo struct {
	ID             string `json:"id"`
	OrganizationID string `json:"organizationId"`
	Name           string `json:"name"`
}

// SyncProfile contains user profile info.
type SyncProfile struct {
	ID            string             `json:"id"`
	Email         string             `json:"email"`
	Key           string             `json:"key"`
	PrivateKey    string             `json:"privateKey"`
	Organizations []SyncOrganization `json:"organizations"`
}

// SyncOrganization represents an organization the user belongs to.
type SyncOrganization struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Key  string `json:"key"`
}

// SyncCipher represents an encrypted vault item from the sync response.
type SyncCipher struct {
	ID             string  `json:"id"`
	Type           int     `json:"type"`
	OrganizationID *string `json:"organizationId"`
	// Key is the optional per-cipher encryption key (newer Bitwarden clients
	// encrypt item data with an individual key, itself encrypted with the
	// user/org key). When present, all item fields must be decrypted with
	// this key instead of the user/org key.
	Key           *string     `json:"key"`
	Name          string      `json:"name"`
	Notes         *string     `json:"notes"`
	Login         *SyncLogin  `json:"login"`
	Card          *SyncCard   `json:"card"`
	SSHKey        *SyncSSHKey `json:"sshKey"`
	Fields        []SyncField `json:"fields"`
	CollectionIDs []string    `json:"collectionIds"`
	DeletedDate   *string     `json:"deletedDate"`
}

// SyncLogin contains encrypted login data.
type SyncLogin struct {
	Username *string `json:"username"`
	Password *string `json:"password"`
	Totp     *string `json:"totp"`
	URI      *string `json:"uri"`
	URIs     []struct {
		URI *string `json:"uri"`
	} `json:"uris"`
	// Fido2Credentials are Bitwarden passkeys. Every string field except
	// CreationDate is an EncString; drop them on the floor and has_fido2
	// stays false even when the web vault shows a passkey.
	Fido2Credentials []SyncFido2Credential `json:"fido2Credentials"`
}

// SyncFido2Credential is one encrypted Bitwarden passkey on a login cipher.
type SyncFido2Credential struct {
	CredentialID    *string `json:"credentialId"`
	KeyType         *string `json:"keyType"`
	KeyAlgorithm    *string `json:"keyAlgorithm"`
	KeyCurve        *string `json:"keyCurve"`
	KeyValue        *string `json:"keyValue"`
	RpID            *string `json:"rpId"`
	UserHandle      *string `json:"userHandle"`
	UserName        *string `json:"userName"`
	Counter         *string `json:"counter"`
	RpName          *string `json:"rpName"`
	UserDisplayName *string `json:"userDisplayName"`
	Discoverable    *string `json:"discoverable"`
	CreationDate    *string `json:"creationDate"`
}

// SyncCard contains encrypted card data.
type SyncCard struct {
	CardholderName *string `json:"cardholderName"`
	Brand          *string `json:"brand"`
	Number         *string `json:"number"`
	ExpMonth       *string `json:"expMonth"`
	ExpYear        *string `json:"expYear"`
	Code           *string `json:"code"`
}

// SyncSSHKey contains encrypted SSH key data (cipher type 5).
type SyncSSHKey struct {
	PrivateKey     *string `json:"privateKey"`
	PublicKey      *string `json:"publicKey"`
	KeyFingerprint *string `json:"keyFingerprint"`
}

// SyncField contains encrypted custom field data.
type SyncField struct {
	Name  *string `json:"name"`
	Value *string `json:"value"`
	Type  int     `json:"type"`
}

// Bitwarden cipher types.
const (
	CipherTypeLogin      = 1
	CipherTypeSecureNote = 2
	CipherTypeCard       = 3
	CipherTypeIdentity   = 4
	CipherTypeSSHKey     = 5
)

// APIClient communicates directly with the Vaultwarden HTTP API.
type APIClient struct {
	baseURL      string
	email        string
	password     string
	clientID     string // Optional: for API key login (bypasses 2FA)
	clientSecret string // Optional: for API key login (bypasses 2FA)
	httpClient   *http.Client
	deviceID     string

	mu           sync.RWMutex
	accessToken  string
	refreshToken string
	tokenExpiry  time.Time
	symKey       SymmetricKey
	orgKeys      map[string]SymmetricKey // keyed by organization ID
	collections  []CollectionInfo        // decrypted collection names/ids
}

// NewAPIClient creates a new Vaultwarden API client.
// clientID and clientSecret are optional — if provided, API key login is used (bypasses 2FA).
func NewAPIClient(baseURL, email, password, clientID, clientSecret string) *APIClient {
	return &APIClient{
		baseURL:      strings.TrimSuffix(baseURL, "/"),
		email:        email,
		password:     password,
		clientID:     clientID,
		clientSecret: clientSecret,
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
		deviceID: stableDeviceID(baseURL, email, clientID),
		orgKeys:  make(map[string]SymmetricKey),
	}
}

// stableDeviceID returns the same device identifier on every start for a given
// server and account. Vaultwarden emails the account a "New Device Logged In"
// alert for every unknown identifier, so a random one alerts on each restart.
func stableDeviceID(baseURL, email, clientID string) string {
	account := clientID
	if account == "" {
		account = strings.ToLower(email)
	}
	name := strings.TrimSuffix(baseURL, "/") + "#vaultwarden-api#" + account
	return uuid.NewSHA1(uuid.NameSpaceURL, []byte(name)).String()
}

// Authenticate performs the full login flow.
// If API key credentials are set, uses client_credentials grant (bypasses 2FA).
// Otherwise, uses password grant (requires 2FA to be disabled or handled).
func (ac *APIClient) Authenticate() error {
	// Step 1: Get KDF parameters.
	prelogin, err := ac.prelogin()
	if err != nil {
		return fmt.Errorf("prelogin: %w", err)
	}

	logger.Info.Printf("KDF type: %d, iterations: %d", prelogin.KDF, prelogin.KDFIterations)

	// Step 2: Derive master key (always needed for decryption).
	masterKey, err := MakeMasterKey(ac.password, ac.email, prelogin.KDF, prelogin.KDFIterations, prelogin.KDFMemory, prelogin.KDFParallelism)
	if err != nil {
		return fmt.Errorf("derive master key: %w", err)
	}

	// Step 3: Login.
	var tokenResp *TokenResponse
	if ac.clientID != "" && ac.clientSecret != "" {
		// API key login — bypasses 2FA.
		logger.Info.Println("Using API key authentication (2FA bypass)")
		tokenResp, err = ac.loginWithAPIKey()
	} else {
		// Password login — requires no 2FA or 2FA handling.
		hashedPassword := HashPassword(ac.password, masterKey)
		tokenResp, err = ac.loginWithPassword(hashedPassword)
	}
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}

	// Step 4: Get the encrypted symmetric key.
	// API key login doesn't return the Key in the token response,
	// so we get it from the sync/profile endpoint.
	encryptedKey := tokenResp.Key
	if encryptedKey == "" {
		// Fetch from sync profile.
		ac.mu.Lock()
		ac.accessToken = tokenResp.AccessToken
		ac.refreshToken = tokenResp.RefreshToken
		ac.tokenExpiry = time.Now().Add(time.Duration(tokenResp.ExpiresIn) * time.Second)
		ac.mu.Unlock()

		encryptedKey, err = ac.fetchProfileKey()
		if err != nil {
			return fmt.Errorf("fetch profile key: %w", err)
		}
	} else {
		ac.mu.Lock()
		ac.accessToken = tokenResp.AccessToken
		ac.refreshToken = tokenResp.RefreshToken
		ac.tokenExpiry = time.Now().Add(time.Duration(tokenResp.ExpiresIn) * time.Second)
		ac.mu.Unlock()
	}

	// Step 5: Decrypt the symmetric key.
	symKey, err := DecryptSymmetricKey(encryptedKey, masterKey)
	if err != nil {
		return fmt.Errorf("decrypt symmetric key: %w", err)
	}

	ac.mu.Lock()
	ac.symKey = symKey
	ac.mu.Unlock()

	logger.Info.Println("Authentication successful")
	return nil
}

// RefreshAccessToken uses the refresh token to get a new access token.
func (ac *APIClient) RefreshAccessToken() error {
	ac.mu.RLock()
	rt := ac.refreshToken
	ac.mu.RUnlock()

	if rt == "" {
		return fmt.Errorf("no refresh token available, re-authentication required")
	}

	data := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {rt},
		"client_id":     {"web"},
	}

	resp, err := ac.httpClient.PostForm(ac.baseURL+"/identity/connect/token", data)
	if err != nil {
		return fmt.Errorf("refresh request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("refresh failed (HTTP %d): %s", resp.StatusCode, string(body))
	}

	var tokenResp TokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tokenResp); err != nil {
		return fmt.Errorf("decode refresh response: %w", err)
	}

	ac.mu.Lock()
	ac.accessToken = tokenResp.AccessToken
	if tokenResp.RefreshToken != "" {
		ac.refreshToken = tokenResp.RefreshToken
	}
	ac.tokenExpiry = time.Now().Add(time.Duration(tokenResp.ExpiresIn) * time.Second)
	ac.mu.Unlock()

	logger.Debug.Println("Token refreshed successfully")
	return nil
}

// EnsureValidToken refreshes the access token if it's expired or about to expire.
func (ac *APIClient) EnsureValidToken() error {
	ac.mu.RLock()
	expiry := ac.tokenExpiry
	ac.mu.RUnlock()

	// Refresh 60 seconds before actual expiry.
	if time.Now().After(expiry.Add(-60 * time.Second)) {
		logger.Debug.Println("Token expiring soon, refreshing...")
		if err := ac.RefreshAccessToken(); err != nil {
			// If refresh fails, try full re-authentication.
			logger.Warn.Println("Token refresh failed, attempting full re-authentication")
			return ac.Authenticate()
		}
	}
	return nil
}

// Sync fetches and decrypts all vault items.
func (ac *APIClient) Sync() ([]DecryptedItem, error) {
	if err := ac.EnsureValidToken(); err != nil {
		return nil, fmt.Errorf("ensure valid token: %w", err)
	}

	ac.mu.RLock()
	token := ac.accessToken
	key := ac.symKey
	ac.mu.RUnlock()

	req, err := http.NewRequest("GET", ac.baseURL+"/api/sync", nil)
	if err != nil {
		return nil, fmt.Errorf("create sync request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	// Advertise a modern client so Vaultwarden includes newer cipher types
	// (e.g. SSH keys, type 5) that it strips for clients that don't claim
	// support via these headers.
	req.Header.Set("Bitwarden-Client-Version", "2025.6.0")
	req.Header.Set("Bitwarden-Client-Name", "cli")

	resp, err := ac.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("sync request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized {
		// Token might be invalid, try to refresh and retry once.
		if err := ac.RefreshAccessToken(); err != nil {
			return nil, fmt.Errorf("sync auth failed, refresh failed: %w", err)
		}
		ac.mu.RLock()
		token = ac.accessToken
		ac.mu.RUnlock()

		req.Header.Set("Authorization", "Bearer "+token)
		resp, err = ac.httpClient.Do(req)
		if err != nil {
			return nil, fmt.Errorf("sync retry: %w", err)
		}
		defer resp.Body.Close()
	}

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("sync failed (HTTP %d): %s", resp.StatusCode, string(body))
	}

	var syncResp SyncResponse
	if err := json.NewDecoder(resp.Body).Decode(&syncResp); err != nil {
		return nil, fmt.Errorf("decode sync response: %w", err)
	}

	// Decrypt org keys if organizations are present.
	orgKeys := make(map[string]SymmetricKey)
	if len(syncResp.Profile.Organizations) > 0 && syncResp.Profile.PrivateKey != "" {
		privateKey, err := DecryptPrivateKey(syncResp.Profile.PrivateKey, key)
		if err != nil {
			logger.Warn.Printf("Failed to decrypt RSA private key, org items will be skipped: %v", err)
		} else {
			for _, org := range syncResp.Profile.Organizations {
				orgKey, err := DecryptOrgKey(org.Key, privateKey)
				if err != nil {
					logger.Warn.Printf("Failed to decrypt org key for %s: %v", org.ID, err)
					continue
				}
				orgKeys[org.ID] = orgKey
				logger.Debug.Printf("Decrypted org key for organization %s", org.ID)
			}
			logger.Info.Printf("Decrypted %d organization key(s)", len(orgKeys))
		}
	}

	// Decrypt collection names (encrypted with the owning org key) so callers
	// can target a collection by name when creating items.
	collections := make([]CollectionInfo, 0, len(syncResp.Collections))
	for _, col := range syncResp.Collections {
		name := col.Name
		if col.OrganizationID != "" {
			if orgKey, ok := orgKeys[col.OrganizationID]; ok {
				if dec, err := DecryptStr(col.Name, orgKey); err == nil && dec != "" {
					name = dec
				}
			}
		}
		collections = append(collections, CollectionInfo{
			ID:             col.ID,
			OrganizationID: col.OrganizationID,
			Name:           name,
		})
	}

	// Cache org keys + collections so writes (UpdateCipherFields, CreateCipher)
	// can resolve them later.
	ac.mu.Lock()
	ac.orgKeys = orgKeys
	ac.collections = collections
	ac.mu.Unlock()

	// Decrypt all ciphers.
	items := make([]DecryptedItem, 0, len(syncResp.Ciphers))
	for _, c := range syncResp.Ciphers {
		// Select the correct decryption key.
		decryptKey := key
		if c.OrganizationID != nil && *c.OrganizationID != "" {
			if orgKey, ok := orgKeys[*c.OrganizationID]; ok {
				decryptKey = orgKey
			} else {
				logger.Debug.Printf("No org key for cipher %s (org %s), skipping", c.ID, *c.OrganizationID)
				continue
			}
		}

		// Unwrap the per-cipher key if this item uses one.
		if c.Key != nil && *c.Key != "" {
			itemKey, err := DecryptItemKey(*c.Key, decryptKey)
			if err != nil {
				logger.Warn.Printf("Failed to decrypt item key for cipher %s: %v", c.ID, err)
				continue
			}
			decryptKey = itemKey
		}

		item, err := decryptCipher(c, decryptKey)
		if err != nil {
			logger.Warn.Printf("Failed to decrypt cipher %s: %v", c.ID, err)
			continue
		}
		items = append(items, item)
	}

	logger.Info.Printf("Synced and decrypted %d vault items", len(items))
	return items, nil
}

// DecryptedItem is a decrypted vault item ready for cache lookup.
type DecryptedItem struct {
	ID       string
	Type     int
	Name     string
	Username string
	Password string
	Notes    string
	URI      string
	TOTP     string
	Fields   map[string]string

	// Card-specific fields (populated when Type == CipherTypeCard).
	CardholderName string
	CardBrand      string
	CardNumber     string
	CardExpMonth   string
	CardExpYear    string
	CardCode       string

	// SSH-key fields (populated when Type == CipherTypeSSHKey).
	SSHPrivateKey  string
	SSHPublicKey   string
	SSHFingerprint string

	// Fido2Credentials are decrypted Bitwarden passkeys (login items only).
	// KeyValue is the PKCS#8 private key — never log it.
	Fido2Credentials []DecryptedFido2

	// CollectionIDs are the org collection IDs this cipher belongs to (empty
	// for personal-vault items). Used for collection-scoped access control.
	CollectionIDs []string

	// Deleted is true when the item is in the trash (soft-deleted).
	Deleted bool
}

// DecryptedFido2 is one decrypted Bitwarden passkey.
type DecryptedFido2 struct {
	CredentialID    string
	KeyType         string
	KeyAlgorithm    string
	KeyCurve        string
	KeyValue        string
	RpID            string
	UserHandle      string
	UserName        string
	Counter         string
	RpName          string
	UserDisplayName string
	Discoverable    string
	CreationDate    string
}

// decryptCipher decrypts a single vault cipher into a DecryptedItem.
func decryptCipher(c SyncCipher, key SymmetricKey) (DecryptedItem, error) {
	item := DecryptedItem{
		ID:            c.ID,
		Type:          c.Type,
		Fields:        make(map[string]string),
		CollectionIDs: c.CollectionIDs,
		Deleted:       c.DeletedDate != nil && *c.DeletedDate != "",
	}

	var err error
	item.Name, err = DecryptStr(c.Name, key)
	if err != nil {
		return item, fmt.Errorf("decrypt name: %w", err)
	}

	if c.Notes != nil {
		item.Notes, _ = DecryptStr(*c.Notes, key)
	}

	if c.Login != nil {
		if c.Login.Username != nil {
			item.Username, _ = DecryptStr(*c.Login.Username, key)
		}
		if c.Login.Password != nil {
			item.Password, _ = DecryptStr(*c.Login.Password, key)
		}
		if c.Login.URI != nil {
			item.URI, _ = DecryptStr(*c.Login.URI, key)
		}
		if item.URI == "" && len(c.Login.URIs) > 0 && c.Login.URIs[0].URI != nil {
			item.URI, _ = DecryptStr(*c.Login.URIs[0].URI, key)
		}
		if c.Login.Totp != nil {
			item.TOTP, _ = DecryptStr(*c.Login.Totp, key)
		}
		if len(c.Login.Fido2Credentials) > 0 {
			item.Fido2Credentials = decryptFido2Credentials(c.Login.Fido2Credentials, key)
		}
	}

	if c.Card != nil {
		if c.Card.CardholderName != nil {
			item.CardholderName, _ = DecryptStr(*c.Card.CardholderName, key)
		}
		if c.Card.Brand != nil {
			item.CardBrand, _ = DecryptStr(*c.Card.Brand, key)
		}
		if c.Card.Number != nil {
			item.CardNumber, _ = DecryptStr(*c.Card.Number, key)
		}
		if c.Card.ExpMonth != nil {
			item.CardExpMonth, _ = DecryptStr(*c.Card.ExpMonth, key)
		}
		if c.Card.ExpYear != nil {
			item.CardExpYear, _ = DecryptStr(*c.Card.ExpYear, key)
		}
		if c.Card.Code != nil {
			item.CardCode, _ = DecryptStr(*c.Card.Code, key)
		}
	}

	if c.SSHKey != nil {
		if c.SSHKey.PrivateKey != nil {
			item.SSHPrivateKey, _ = DecryptStr(*c.SSHKey.PrivateKey, key)
		}
		if c.SSHKey.PublicKey != nil {
			item.SSHPublicKey, _ = DecryptStr(*c.SSHKey.PublicKey, key)
		}
		if c.SSHKey.KeyFingerprint != nil {
			item.SSHFingerprint, _ = DecryptStr(*c.SSHKey.KeyFingerprint, key)
		}
	}

	for _, f := range c.Fields {
		var name, value string
		if f.Name != nil {
			name, _ = DecryptStr(*f.Name, key)
		}
		if f.Value != nil {
			value, _ = DecryptStr(*f.Value, key)
		}
		if name != "" {
			item.Fields[name] = value
		}
	}

	return item, nil
}

func decStrPtr(enc *string, key SymmetricKey) string {
	if enc == nil || *enc == "" {
		return ""
	}
	plain, err := DecryptStr(*enc, key)
	if err != nil {
		return ""
	}
	return plain
}

func decryptFido2Credentials(creds []SyncFido2Credential, key SymmetricKey) []DecryptedFido2 {
	out := make([]DecryptedFido2, 0, len(creds))
	for _, c := range creds {
		item := DecryptedFido2{
			CredentialID:    decStrPtr(c.CredentialID, key),
			KeyType:         decStrPtr(c.KeyType, key),
			KeyAlgorithm:    decStrPtr(c.KeyAlgorithm, key),
			KeyCurve:        decStrPtr(c.KeyCurve, key),
			KeyValue:        decStrPtr(c.KeyValue, key),
			RpID:            decStrPtr(c.RpID, key),
			UserHandle:      decStrPtr(c.UserHandle, key),
			UserName:        decStrPtr(c.UserName, key),
			Counter:         decStrPtr(c.Counter, key),
			RpName:          decStrPtr(c.RpName, key),
			UserDisplayName: decStrPtr(c.UserDisplayName, key),
			Discoverable:    decStrPtr(c.Discoverable, key),
		}
		if c.CreationDate != nil {
			item.CreationDate = *c.CreationDate
		}
		if item.KeyValue == "" && item.CredentialID == "" {
			continue
		}
		out = append(out, item)
	}
	return out
}

// prelogin fetches KDF parameters for the given email.
func (ac *APIClient) prelogin() (*PreloginResponse, error) {
	body := fmt.Sprintf(`{"email":"%s"}`, ac.email)
	resp, err := ac.httpClient.Post(
		ac.baseURL+"/identity/accounts/prelogin",
		"application/json",
		strings.NewReader(body),
	)
	if err != nil {
		return nil, fmt.Errorf("prelogin request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("prelogin failed (HTTP %d): %s", resp.StatusCode, string(respBody))
	}

	var result PreloginResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("decode prelogin: %w", err)
	}

	return &result, nil
}

// loginWithPassword authenticates with email + hashed password (requires no 2FA or 2FA handling).
func (ac *APIClient) loginWithPassword(hashedPassword string) (*TokenResponse, error) {
	data := url.Values{
		"grant_type":       {"password"},
		"username":         {ac.email},
		"password":         {hashedPassword},
		"scope":            {"api offline_access"},
		"client_id":        {"web"},
		"deviceType":       {"14"},
		"deviceIdentifier": {ac.deviceID},
		"deviceName":       {"vaultwarden-api"},
	}

	return ac.doTokenRequest(data)
}

// loginWithAPIKey authenticates with API key (client_credentials). Bypasses 2FA.
func (ac *APIClient) loginWithAPIKey() (*TokenResponse, error) {
	data := url.Values{
		"grant_type":       {"client_credentials"},
		"client_id":        {ac.clientID},
		"client_secret":    {ac.clientSecret},
		"scope":            {"api"},
		"deviceType":       {"14"},
		"deviceIdentifier": {ac.deviceID},
		"deviceName":       {"vaultwarden-api"},
	}

	return ac.doTokenRequest(data)
}

// doTokenRequest sends a token request and parses the response.
func (ac *APIClient) doTokenRequest(data url.Values) (*TokenResponse, error) {
	resp, err := ac.httpClient.PostForm(ac.baseURL+"/identity/connect/token", data)
	if err != nil {
		return nil, fmt.Errorf("token request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("login failed (HTTP %d): %s", resp.StatusCode, string(body))
	}

	var tokenResp TokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tokenResp); err != nil {
		return nil, fmt.Errorf("decode login response: %w", err)
	}

	return &tokenResp, nil
}

// fetchProfileKey gets the encrypted symmetric key from the user's profile.
// Used when API key login doesn't return the Key in the token response.
func (ac *APIClient) fetchProfileKey() (string, error) {
	ac.mu.RLock()
	token := ac.accessToken
	ac.mu.RUnlock()

	req, err := http.NewRequest("GET", ac.baseURL+"/api/sync", nil)
	if err != nil {
		return "", fmt.Errorf("create sync request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := ac.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("sync request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("sync failed (HTTP %d): %s", resp.StatusCode, string(body))
	}

	var syncResp SyncResponse
	if err := json.NewDecoder(resp.Body).Decode(&syncResp); err != nil {
		return "", fmt.Errorf("decode sync: %w", err)
	}

	if syncResp.Profile.Key == "" {
		return "", fmt.Errorf("profile key is empty")
	}

	return syncResp.Profile.Key, nil
}

// --- Writing values back to the vault -------------------------------------

// UpdatableFields are the login/item fields UpdateCipherFields can modify.
// Keys: "password", "username", "uri", "totp", "notes", "name", and
// "passkey_counter" (decimal; raises the first passkey's sign counter).
// Custom fields are a separate map (name → new value), merged by
// mergeCustomFields: named fields are replaced, unknown names are added,
// every other custom field is left encrypted as-is.
var UpdatableFields = []string{"password", "username", "uri", "totp", "notes", "name", "passkey_counter"}

// buildLogin is the login object PUT back for a login cipher: every existing
// field passes through encrypted as it was, then the requested ones are
// re-encrypted. Vaultwarden replaces the whole login on PUT, so anything left
// out here (passkeys above all) is deleted.
func buildLogin(login map[string]interface{}, updates map[string]string, key SymmetricKey) (map[string]interface{}, error) {
	enc := func(plain string) (string, error) { return EncryptStr(plain, key) }
	out := make(map[string]interface{}, len(login)+4)
	for k, v := range login {
		out[k] = v
	}
	if uris, ok := login["uris"].([]interface{}); ok {
		norm := make([]interface{}, 0, len(uris))
		for _, u := range uris {
			um, _ := u.(map[string]interface{})
			if um == nil {
				continue
			}
			norm = append(norm, map[string]interface{}{"uri": um["uri"], "match": um["match"]})
		}
		out["uris"] = norm
	}
	for _, f := range []string{"username", "password", "totp"} {
		if v, ok := updates[f]; ok {
			e, err := enc(v)
			if err != nil {
				return nil, err
			}
			out[f] = e
		}
	}
	if v, ok := updates["uri"]; ok {
		e, err := enc(v)
		if err != nil {
			return nil, err
		}
		out["uris"] = []interface{}{map[string]interface{}{"uri": e, "match": nil}}
	}
	if v, ok := updates["passkey_counter"]; ok {
		if err := setPasskeyCounter(out, v, key); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// setPasskeyCounter raises the first passkey's sign counter, the one Bitwarden
// clients sign with. A relying party rejects a counter at or below the last one
// it saw, so the counter may only go up.
func setPasskeyCounter(login map[string]interface{}, value string, key SymmetricKey) error {
	next, err := strconv.ParseUint(strings.TrimSpace(value), 10, 32)
	if err != nil {
		return fmt.Errorf("passkey_counter must be an unsigned 32-bit integer")
	}
	creds, _ := login["fido2Credentials"].([]interface{})
	if len(creds) == 0 {
		return fmt.Errorf("item has no passkey")
	}
	src, ok := creds[0].(map[string]interface{})
	if !ok {
		return fmt.Errorf("passkey is malformed")
	}
	var cur uint64
	if raw := asString(src["counter"]); raw != "" {
		plain, err := DecryptStr(raw, key)
		if err != nil {
			return fmt.Errorf("decrypt passkey counter: %w", err)
		}
		if plain != "" {
			if cur, err = strconv.ParseUint(plain, 10, 32); err != nil {
				return fmt.Errorf("stored passkey counter %q is not a number", plain)
			}
		}
	}
	if next <= cur {
		return fmt.Errorf("passkey_counter %d is not above the stored %d", next, cur)
	}
	e, err := EncryptStr(strconv.FormatUint(next, 10), key)
	if err != nil {
		return err
	}
	dst := make(map[string]interface{}, len(src))
	for k, v := range src {
		dst[k] = v
	}
	dst["counter"] = e
	out := make([]interface{}, len(creds))
	copy(out, creds)
	out[0] = dst
	login["fido2Credentials"] = out
	return nil
}

// keyForCipher resolves the symmetric key that a cipher's fields are encrypted
// with: the user key, or the org key when the cipher belongs to an org, then
// the per-cipher item key when the cipher carries its own "key".
func (ac *APIClient) keyForCipher(orgID, cipherKey string) (SymmetricKey, error) {
	ac.mu.RLock()
	base := ac.symKey
	var found bool
	if orgID != "" {
		if k, ok := ac.orgKeys[orgID]; ok {
			base = k
			found = true
		}
	}
	ac.mu.RUnlock()

	if orgID != "" && !found {
		return SymmetricKey{}, fmt.Errorf("no org key cached for organization %s (sync first)", orgID)
	}
	if cipherKey != "" {
		return DecryptItemKey(cipherKey, base)
	}
	return base, nil
}

// getCipherRaw fetches the still-encrypted cipher object from the server.
func (ac *APIClient) getCipherRaw(id string) (map[string]interface{}, error) {
	ac.mu.RLock()
	token := ac.accessToken
	ac.mu.RUnlock()

	req, err := http.NewRequest("GET", ac.baseURL+"/api/ciphers/"+id, nil)
	if err != nil {
		return nil, fmt.Errorf("create get cipher request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := ac.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("get cipher request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("get cipher failed (HTTP %d): %s", resp.StatusCode, string(body))
	}

	var m map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
		return nil, fmt.Errorf("decode cipher: %w", err)
	}
	return m, nil
}

// putCipher writes a full cipher request model back to the server.
func (ac *APIClient) putCipher(id string, body map[string]interface{}) error {
	ac.mu.RLock()
	token := ac.accessToken
	ac.mu.RUnlock()

	buf, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("marshal cipher: %w", err)
	}

	req, err := http.NewRequest("PUT", ac.baseURL+"/api/ciphers/"+id, bytes.NewReader(buf))
	if err != nil {
		return fmt.Errorf("create put cipher request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := ac.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("put cipher request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("put cipher failed (HTTP %d): %s", resp.StatusCode, string(respBody))
	}
	return nil
}

// UpdateCipherFields re-encrypts and writes the requested fields of an existing
// cipher. Only the named login fields are re-encrypted. customFields merges
// into the cipher's custom fields (replace by name, add missing). Every other
// encrypted value is passed back verbatim, so unrelated data cannot be corrupted.
func (ac *APIClient) UpdateCipherFields(id string, updates map[string]string, customFields map[string]string) error {
	if len(updates) == 0 && len(customFields) == 0 {
		return fmt.Errorf("no fields to update")
	}
	if err := ac.EnsureValidToken(); err != nil {
		return fmt.Errorf("ensure token: %w", err)
	}

	cur, err := ac.getCipherRaw(id)
	if err != nil {
		return err
	}

	orgID := asString(cur["organizationId"])
	cipherKey := asString(cur["key"])
	key, err := ac.keyForCipher(orgID, cipherKey)
	if err != nil {
		return fmt.Errorf("resolve cipher key: %w", err)
	}
	enc := func(plain string) (string, error) { return EncryptStr(plain, key) }

	// Pass through unchanged encrypted fields verbatim.
	body := map[string]interface{}{
		"type":                  cur["type"],
		"organizationId":        cur["organizationId"],
		"folderId":              cur["folderId"],
		"favorite":              cur["favorite"],
		"reprompt":              cur["reprompt"],
		"name":                  cur["name"],
		"notes":                 cur["notes"],
		"fields":                cur["fields"],
		"card":                  cur["card"],
		"identity":              cur["identity"],
		"key":                   cur["key"],
		"lastKnownRevisionDate": cur["revisionDate"],
	}

	if v, ok := updates["name"]; ok {
		e, err := enc(v)
		if err != nil {
			return err
		}
		body["name"] = e
	}
	if v, ok := updates["notes"]; ok {
		e, err := enc(v)
		if err != nil {
			return err
		}
		body["notes"] = e
	}

	// Login subfields (only for login-type ciphers).
	if int(asFloat(cur["type"])) == CipherTypeLogin {
		login, _ := cur["login"].(map[string]interface{})
		outLogin, err := buildLogin(login, updates, key)
		if err != nil {
			return err
		}
		body["login"] = outLogin
	} else if _, ok := updates["passkey_counter"]; ok {
		return fmt.Errorf("passkey_counter applies to login items only")
	}

	if len(customFields) > 0 {
		merged, err := mergeCustomFields(cur["fields"], customFields, key)
		if err != nil {
			return fmt.Errorf("merge custom fields: %w", err)
		}
		body["fields"] = merged
	}

	return ac.putCipher(id, body)
}

// mergeCustomFields re-encrypts named custom fields and appends any that are
// not already on the cipher. Existing fields keep their type and linkedId.
// New fields are hidden (Bitwarden type 1), matching CreateCipher.
func mergeCustomFields(existing interface{}, updates map[string]string, key SymmetricKey) ([]interface{}, error) {
	enc := func(plain string) (string, error) { return EncryptStr(plain, key) }
	pending := make(map[string]string, len(updates))
	for name, value := range updates {
		pending[name] = value
	}

	var raw []interface{}
	if existing != nil {
		var ok bool
		raw, ok = existing.([]interface{})
		if !ok {
			return nil, fmt.Errorf("cipher fields are not a list")
		}
	}

	out := make([]interface{}, 0, len(raw)+len(pending))
	for _, item := range raw {
		fm, ok := item.(map[string]interface{})
		if !ok {
			out = append(out, item)
			continue
		}
		name, err := DecryptStr(asString(fm["name"]), key)
		if err != nil || name == "" {
			out = append(out, fm)
			continue
		}
		value, replace := pending[name]
		if !replace {
			out = append(out, fm)
			continue
		}
		encValue, err := enc(value)
		if err != nil {
			return nil, fmt.Errorf("encrypt field %q: %w", name, err)
		}
		updated := map[string]interface{}{
			"type":  fm["type"],
			"name":  fm["name"],
			"value": encValue,
		}
		if linked, ok := fm["linkedId"]; ok {
			updated["linkedId"] = linked
		}
		out = append(out, updated)
		delete(pending, name)
	}

	for name, value := range pending {
		encName, err := enc(name)
		if err != nil {
			return nil, fmt.Errorf("encrypt field name %q: %w", name, err)
		}
		encValue, err := enc(value)
		if err != nil {
			return nil, fmt.Errorf("encrypt field %q: %w", name, err)
		}
		out = append(out, map[string]interface{}{
			"type":  1,
			"name":  encName,
			"value": encValue,
		})
	}
	return out, nil
}

// Collections returns the cached, decrypted org collections (name + ids).
func (ac *APIClient) Collections() []CollectionInfo {
	ac.mu.RLock()
	defer ac.mu.RUnlock()
	out := make([]CollectionInfo, len(ac.collections))
	copy(out, ac.collections)
	return out
}

// CipherSpec describes a new vault item to create. Only Name and Type are
// required; all other fields are optional. For organization items, set
// OrganizationID and CollectionIDs (the cipher is created via the org create
// endpoint); otherwise the item is created in the service account's personal
// vault.
type CipherSpec struct {
	Name           string
	Type           int // Bitwarden cipher type; defaults to Login (1)
	Username       string
	Password       string
	URI            string
	Totp           string
	Notes          string
	Fields         map[string]string
	OrganizationID string
	CollectionIDs  []string
}

// CreateCipher encrypts and creates a new vault item, returning the new
// cipher's ID. Org items (OrganizationID set) are encrypted with the org key
// and posted to /api/ciphers/create with their collection assignments;
// personal items are encrypted with the user key and posted to /api/ciphers.
func (ac *APIClient) CreateCipher(spec CipherSpec) (string, error) {
	if spec.Name == "" {
		return "", fmt.Errorf("cipher name is required")
	}
	if err := ac.EnsureValidToken(); err != nil {
		return "", fmt.Errorf("ensure token: %w", err)
	}

	cipherType := spec.Type
	if cipherType == 0 {
		cipherType = CipherTypeLogin
	}

	// Resolve the encryption key: org key for org items, else the user key.
	// New ciphers are created without a per-cipher key (key: null), so fields
	// are encrypted directly with the resolved org/user key.
	key, err := ac.keyForCipher(spec.OrganizationID, "")
	if err != nil {
		return "", fmt.Errorf("resolve cipher key: %w", err)
	}
	enc := func(plain string) (string, error) { return EncryptStr(plain, key) }

	encName, err := enc(spec.Name)
	if err != nil {
		return "", fmt.Errorf("encrypt name: %w", err)
	}

	cipher := map[string]interface{}{
		"type":     cipherType,
		"name":     encName,
		"favorite": false,
	}
	if spec.OrganizationID != "" {
		cipher["organizationId"] = spec.OrganizationID
	}
	if spec.Notes != "" {
		e, err := enc(spec.Notes)
		if err != nil {
			return "", fmt.Errorf("encrypt notes: %w", err)
		}
		cipher["notes"] = e
	}
	if len(spec.Fields) > 0 {
		fields := make([]map[string]interface{}, 0, len(spec.Fields))
		for name, value := range spec.Fields {
			encFieldName, err := enc(name)
			if err != nil {
				return "", fmt.Errorf("encrypt field name: %w", err)
			}
			encFieldValue, err := enc(value)
			if err != nil {
				return "", fmt.Errorf("encrypt field value: %w", err)
			}
			fields = append(fields, map[string]interface{}{
				"type":  1, // hidden field
				"name":  encFieldName,
				"value": encFieldValue,
			})
		}
		cipher["fields"] = fields
	}

	if cipherType == CipherTypeLogin {
		login := map[string]interface{}{}
		if spec.Username != "" {
			if e, err := enc(spec.Username); err == nil {
				login["username"] = e
			} else {
				return "", fmt.Errorf("encrypt username: %w", err)
			}
		}
		if spec.Password != "" {
			if e, err := enc(spec.Password); err == nil {
				login["password"] = e
			} else {
				return "", fmt.Errorf("encrypt password: %w", err)
			}
		}
		if spec.Totp != "" {
			if e, err := enc(spec.Totp); err == nil {
				login["totp"] = e
			} else {
				return "", fmt.Errorf("encrypt totp: %w", err)
			}
		}
		if spec.URI != "" {
			if e, err := enc(spec.URI); err == nil {
				login["uris"] = []interface{}{map[string]interface{}{"uri": e, "match": nil}}
			} else {
				return "", fmt.Errorf("encrypt uri: %w", err)
			}
		}
		cipher["login"] = login
	}

	var body map[string]interface{}
	var path string
	if spec.OrganizationID != "" {
		path = "/api/ciphers/create"
		body = map[string]interface{}{
			"cipher":        cipher,
			"collectionIds": spec.CollectionIDs,
		}
	} else {
		path = "/api/ciphers"
		body = cipher
	}

	return ac.postCipher(path, body)
}

// postCipher POSTs a cipher create request and returns the new cipher's ID.
func (ac *APIClient) postCipher(path string, body map[string]interface{}) (string, error) {
	ac.mu.RLock()
	token := ac.accessToken
	ac.mu.RUnlock()

	buf, err := json.Marshal(body)
	if err != nil {
		return "", fmt.Errorf("marshal cipher: %w", err)
	}

	req, err := http.NewRequest("POST", ac.baseURL+path, bytes.NewReader(buf))
	if err != nil {
		return "", fmt.Errorf("create post cipher request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := ac.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("post cipher request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("create cipher failed (HTTP %d): %s", resp.StatusCode, string(respBody))
	}

	var created map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		return "", fmt.Errorf("decode created cipher: %w", err)
	}
	return asString(created["id"]), nil
}

// DeleteCipher permanently deletes a cipher by ID.
func (ac *APIClient) DeleteCipher(id string) error {
	if id == "" {
		return fmt.Errorf("cipher id is required")
	}
	if err := ac.EnsureValidToken(); err != nil {
		return fmt.Errorf("ensure token: %w", err)
	}

	ac.mu.RLock()
	token := ac.accessToken
	ac.mu.RUnlock()

	req, err := http.NewRequest("DELETE", ac.baseURL+"/api/ciphers/"+id, nil)
	if err != nil {
		return fmt.Errorf("create delete cipher request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := ac.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("delete cipher request: %w", err)
	}
	defer resp.Body.Close()

	// Vaultwarden returns 200 on success; some versions return 204.
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		respBody, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("delete cipher failed (HTTP %d): %s", resp.StatusCode, string(respBody))
	}
	return nil
}

// SoftDeleteCipher moves a cipher to the trash (recoverable). Restored via
// RestoreCipher.
func (ac *APIClient) SoftDeleteCipher(id string) error {
	return ac.cipherAction("PUT", "/api/ciphers/"+id+"/delete")
}

// RestoreCipher restores a soft-deleted (trashed) cipher.
func (ac *APIClient) RestoreCipher(id string) error {
	return ac.cipherAction("PUT", "/api/ciphers/"+id+"/restore")
}

// SetCipherCollections assigns an (org) cipher to the given collection IDs.
func (ac *APIClient) SetCipherCollections(id string, collectionIDs []string) error {
	if err := ac.EnsureValidToken(); err != nil {
		return fmt.Errorf("ensure token: %w", err)
	}
	ac.mu.RLock()
	token := ac.accessToken
	ac.mu.RUnlock()

	body, err := json.Marshal(map[string]interface{}{"collectionIds": collectionIDs})
	if err != nil {
		return fmt.Errorf("marshal collections: %w", err)
	}
	req, err := http.NewRequest("POST", ac.baseURL+"/api/ciphers/"+id+"/collections", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("create collections request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := ac.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("collections request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		respBody, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("set collections failed (HTTP %d): %s", resp.StatusCode, string(respBody))
	}
	return nil
}

// cipherAction performs a simple authenticated state-change request on a cipher.
func (ac *APIClient) cipherAction(method, path string) error {
	if err := ac.EnsureValidToken(); err != nil {
		return fmt.Errorf("ensure token: %w", err)
	}
	ac.mu.RLock()
	token := ac.accessToken
	ac.mu.RUnlock()

	req, err := http.NewRequest(method, ac.baseURL+path, nil)
	if err != nil {
		return fmt.Errorf("create %s %s request: %w", method, path, err)
	}
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := ac.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("%s %s request: %w", method, path, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		respBody, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("%s %s failed (HTTP %d): %s", method, path, resp.StatusCode, string(respBody))
	}
	return nil
}

func asString(v interface{}) string {
	s, _ := v.(string)
	return s
}

func asFloat(v interface{}) float64 {
	f, _ := v.(float64)
	return f
}
