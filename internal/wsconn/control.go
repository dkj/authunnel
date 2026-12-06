package wsconn

import (
	"encoding/json"
	"time"
)

// ControlMessage is a JSON envelope sent over WebSocket text frames.
type ControlMessage struct {
	Type string          `json:"type"`
	Data json.RawMessage `json:"data,omitempty"`
}

const (
	TypeExpiryWarning = "expiry_warning"
	TypeTokenRefresh  = "token_refresh"
	TypeTokenAccepted = "token_accepted"
	TypeTokenRejected = "token_rejected"
	TypeDisconnect    = "disconnect"
)

// Only a token-expiry warning asks the client to refresh its access token.
const (
	WarningTokenExpiry = "token"
	WarningMaxDuration = "max_duration"
)

type ExpiryWarning struct {
	ExpiresAt string `json:"expires_at"`
	Reason    string `json:"reason"`
}

type TokenRefresh struct {
	AccessToken string `json:"access_token"`
}

type TokenAccepted struct {
	ExpiresAt string `json:"expires_at"`
	// Older servers omit this field. Clients warn only when it is true.
	NotExtended bool `json:"not_extended,omitempty"`
}

// ReasonPayload is shared by token_rejected and disconnect.
type ReasonPayload struct {
	Reason string `json:"reason"`
}

func NewExpiryWarning(reason string, deadline time.Time) ControlMessage {
	return controlMessage(TypeExpiryWarning, ExpiryWarning{ExpiresAt: deadline.Format(time.RFC3339), Reason: reason})
}

func NewTokenRefresh(token string) ControlMessage {
	return controlMessage(TypeTokenRefresh, TokenRefresh{AccessToken: token})
}

func NewTokenAccepted(deadline time.Time, notExtended bool) ControlMessage {
	return controlMessage(TypeTokenAccepted, TokenAccepted{ExpiresAt: deadline.Format(time.RFC3339), NotExtended: notExtended})
}

func NewTokenRejected(reason string) ControlMessage {
	return controlMessage(TypeTokenRejected, ReasonPayload{Reason: reason})
}

func NewDisconnect(reason string) ControlMessage {
	return controlMessage(TypeDisconnect, ReasonPayload{Reason: reason})
}

func controlMessage(kind string, payload any) ControlMessage {
	data, err := json.Marshal(payload)
	if err != nil {
		// All callers use the fixed string and boolean payload fields above.
		panic(err)
	}
	return ControlMessage{Type: kind, Data: data}
}
