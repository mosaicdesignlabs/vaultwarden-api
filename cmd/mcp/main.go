// Command mcp is a Model Context Protocol (MCP) stdio server that exposes a
// Vaultwarden vault to AI agents. It is a thin client over the vaultwarden-api
// REST sidecar: configure VAULTWARDEN_API_URL and VAULTWARDEN_API_KEY (the same
// scoped key an agent should use), then register this binary as an MCP server
// in your agent (Cursor, Claude Desktop, etc.).
//
// It implements the minimal MCP surface over newline-delimited JSON-RPC 2.0:
// initialize, tools/list, and tools/call. No external dependencies.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	serverName      = "vaultwarden-mcp"
	serverVersion   = "0.1.0"
	protocolVersion = "2024-11-05"
)

// --- JSON-RPC plumbing ----------------------------------------------------

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcResponse struct {
	JSONRPC string      `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  interface{} `json:"result,omitempty"`
	Error   *rpcError   `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type server struct {
	apiURL string
	apiKey string
	http   *http.Client
	out    *bufio.Writer
}

func main() {
	apiURL := strings.TrimSuffix(os.Getenv("VAULTWARDEN_API_URL"), "/")
	apiKey := os.Getenv("VAULTWARDEN_API_KEY")
	if apiURL == "" || apiKey == "" {
		fmt.Fprintln(os.Stderr, "vaultwarden-mcp: VAULTWARDEN_API_URL and VAULTWARDEN_API_KEY are required")
		os.Exit(1)
	}

	s := &server{
		apiURL: apiURL,
		apiKey: apiKey,
		http:   &http.Client{Timeout: 20 * time.Second},
		out:    bufio.NewWriter(os.Stdout),
	}

	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal(line, &req); err != nil {
			continue
		}
		s.handle(req)
	}
}

func (s *server) handle(req rpcRequest) {
	switch req.Method {
	case "initialize":
		s.reply(req.ID, map[string]interface{}{
			"protocolVersion": protocolVersion,
			"capabilities":    map[string]interface{}{"tools": map[string]interface{}{}},
			"serverInfo":      map[string]interface{}{"name": serverName, "version": serverVersion},
		})
	case "tools/list":
		s.reply(req.ID, map[string]interface{}{"tools": toolDefs()})
	case "tools/call":
		s.callTool(req)
	case "ping":
		s.reply(req.ID, map[string]interface{}{})
	default:
		// Notifications (no id), e.g. notifications/initialized — ignore.
		if len(req.ID) > 0 {
			s.replyErr(req.ID, -32601, "method not found: "+req.Method)
		}
	}
}

func (s *server) reply(id json.RawMessage, result interface{}) {
	s.write(rpcResponse{JSONRPC: "2.0", ID: id, Result: result})
}

func (s *server) replyErr(id json.RawMessage, code int, msg string) {
	s.write(rpcResponse{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: code, Message: msg}})
}

func (s *server) write(resp rpcResponse) {
	b, err := json.Marshal(resp)
	if err != nil {
		return
	}
	s.out.Write(b)
	s.out.WriteByte('\n')
	s.out.Flush()
}

// toolText returns a tools/call result wrapping plain text.
func toolText(text string, isErr bool) map[string]interface{} {
	return map[string]interface{}{
		"content": []map[string]interface{}{{"type": "text", "text": text}},
		"isError": isErr,
	}
}

// --- Tool definitions -----------------------------------------------------

func toolDefs() []map[string]interface{} {
	strProp := func(desc string) map[string]interface{} {
		return map[string]interface{}{"type": "string", "description": desc}
	}
	obj := func(props map[string]interface{}, required ...string) map[string]interface{} {
		m := map[string]interface{}{"type": "object", "properties": props}
		if len(required) > 0 {
			m["required"] = required
		}
		return m
	}
	return []map[string]interface{}{
		{
			"name":        "vault_search",
			"description": "Search the vault for credentials by name and/or website URL/domain. Returns ranked candidates (no secret values). Use this first to find the exact item name.",
			"inputSchema": obj(map[string]interface{}{
				"query": strProp("free-text name query"),
				"uri":   strProp("website domain or URL, e.g. digikey.com"),
			}),
		},
		{
			"name":        "vault_get_secret",
			"description": "Get the primary secret value (password or token) for an item by exact name.",
			"inputSchema": obj(map[string]interface{}{"name": strProp("item name")}, "name"),
		},
		{
			"name":        "vault_get_login",
			"description": "Get the full login for an item: username, password, uri, notes (no TOTP code).",
			"inputSchema": obj(map[string]interface{}{"name": strProp("item name")}, "name"),
		},
		{
			"name":        "vault_totp",
			"description": "Get the current 6-digit TOTP/2FA code for an item that has a TOTP seed.",
			"inputSchema": obj(map[string]interface{}{"name": strProp("item name")}, "name"),
		},
		{
			"name":        "vault_generate",
			"description": "Generate a strong password. mode=passphrase (default) or random.",
			"inputSchema": obj(map[string]interface{}{
				"mode":   strProp("passphrase | random"),
				"length": map[string]interface{}{"type": "integer", "description": "random length"},
			}),
		},
		{
			"name":        "vault_create",
			"description": "Create a new credential. Provide a unique name and a target collection. Set generate=true to auto-create a password.",
			"inputSchema": obj(map[string]interface{}{
				"name":       strProp("unique item name"),
				"username":   strProp("login username"),
				"password":   strProp("password (omit and set generate=true to auto-generate)"),
				"uri":        strProp("login URI"),
				"collection": strProp("target collection name"),
				"generate":   map[string]interface{}{"type": "boolean", "description": "auto-generate password"},
			}, "name"),
		},
		{
			"name":        "vault_list",
			"description": "List all item names visible to this key (no secret values).",
			"inputSchema": obj(map[string]interface{}{}),
		},
		{
			"name":        "vault_collections",
			"description": "List the collections this key can see.",
			"inputSchema": obj(map[string]interface{}{}),
		},
	}
}

// --- Tool dispatch --------------------------------------------------------

func (s *server) callTool(req rpcRequest) {
	var p struct {
		Name      string                 `json:"name"`
		Arguments map[string]interface{} `json:"arguments"`
	}
	if err := json.Unmarshal(req.Params, &p); err != nil {
		s.replyErr(req.ID, -32602, "invalid params")
		return
	}
	args := p.Arguments
	if args == nil {
		args = map[string]interface{}{}
	}

	text, err := s.dispatch(p.Name, args)
	if err != nil {
		s.reply(req.ID, toolText(err.Error(), true))
		return
	}
	s.reply(req.ID, toolText(text, false))
}

func (s *server) dispatch(name string, args map[string]interface{}) (string, error) {
	str := func(k string) string {
		if v, ok := args[k].(string); ok {
			return v
		}
		return ""
	}
	switch name {
	case "vault_search":
		q := url.Values{}
		if v := str("query"); v != "" {
			q.Set("q", v)
		}
		if v := str("uri"); v != "" {
			q.Set("uri", v)
		}
		if len(q) == 0 {
			return "", fmt.Errorf("provide query and/or uri")
		}
		return s.apiGet("/search?" + q.Encode())
	case "vault_get_secret":
		return s.apiGet("/secret/" + url.PathEscape(str("name")))
	case "vault_get_login":
		return s.apiGet("/item/" + url.PathEscape(str("name")))
	case "vault_totp":
		return s.apiGet("/totp/" + url.PathEscape(str("name")))
	case "vault_list":
		return s.apiGet("/items")
	case "vault_collections":
		return s.apiGet("/collections")
	case "vault_generate":
		return s.apiPost("/generate", args)
	case "vault_create":
		return s.apiPost("/items", args)
	default:
		return "", fmt.Errorf("unknown tool: %s", name)
	}
}

// --- REST client ----------------------------------------------------------

func (s *server) apiGet(path string) (string, error) { return s.do("GET", path, nil) }

func (s *server) apiPost(path string, body interface{}) (string, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	return s.do("POST", path, b)
}

func (s *server) do(method, path string, body []byte) (string, error) {
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, s.apiURL+path, rdr)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+s.apiKey)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.http.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("vault API %s %s: HTTP %d: %s", method, path, resp.StatusCode, string(out))
	}
	return string(out), nil
}
