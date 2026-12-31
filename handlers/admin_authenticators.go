package handlers

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/authsec-ai/authsec/config"
	"github.com/authsec-ai/authsec/internal/lockout"
	"github.com/authsec-ai/authsec/internal/sharedmodels"
	"github.com/authsec-ai/authsec/internal/tenancy"
	"github.com/authsec-ai/authsec/middlewares"
	"github.com/authsec-ai/authsec/utils"
)

type authenticator struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Encrypted string `json:"secret_encrypted"`
}

type pendingAuthenticator struct {
	Device  authenticator `json:"device"`
	Expires time.Time     `json:"expires"`
}

// Keep the original slot readable by existing sign-in clients and retain
// unrelated method metadata and recovery codes when changing devices.
type authenticatorSet struct {
	Extra   []authenticator       `json:"additional_devices"`
	Pending *pendingAuthenticator `json:"pending_device"`
}

func readAuthenticators(method *sharedmodels.MFAMethod) ([]authenticator, *pendingAuthenticator, error) {
	var first authenticator
	var rest authenticatorSet
	if err := json.Unmarshal(method.MethodData, &first); err != nil {
		return nil, nil, err
	}
	if err := json.Unmarshal(method.MethodData, &rest); err != nil {
		return nil, nil, err
	}
	if first.Encrypted == "" {
		return nil, nil, errors.New("missing primary authenticator")
	}
	if first.ID == "" {
		first.ID = method.ID.String()
		first.Name = "Original authenticator"
	}
	return append([]authenticator{first}, rest.Extra...), rest.Pending, nil
}

func storeAuthenticators(tx *gorm.DB, method *sharedmodels.MFAMethod, devices []authenticator, pending *pendingAuthenticator) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(method.MethodData, &fields); err != nil {
		return err
	}
	for key, value := range map[string]any{
		"id":                 devices[0].ID,
		"name":               devices[0].Name,
		"secret_encrypted":   devices[0].Encrypted,
		"additional_devices": devices[1:],
		"pending_device":     pending,
	} {
		data, err := json.Marshal(value)
		if err != nil {
			return err
		}
		fields[key] = data
	}
	data, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	update := tx.Model(method).Where("enabled = ? AND client_id = ?", true, method.ClientID).Update("method_data", string(data))
	if update.Error != nil {
		return update.Error
	}
	if update.RowsAffected != 1 {
		return errDeviceConflict
	}
	return nil
}

func matchAuthenticator(devices []authenticator, code string) (int64, bool) {
	for _, device := range devices {
		secret, err := utils.DecryptString(device.Encrypted)
		if err != nil {
			continue
		}
		if step, valid := lockout.MatchTOTPStep(secret, code, 1); valid {
			return step, true
		}
	}
	return -1, false
}

type authenticatorRequest struct {
	Name    string `json:"name"`
	ID      string `json:"id"`
	Code    string `json:"code"`
	NewCode string `json:"new_code"`
}

// Only a device that remains enrolled may authorize removal. Pending
// devices cannot authorize their own enrollment or sign in.
func (req authenticatorRequest) authorizingDevices(action string, devices []authenticator, pending *pendingAuthenticator) ([]authenticator, error) {
	if action == "confirm" {
		if pending == nil || pending.Device.ID != req.ID || !time.Now().Before(pending.Expires) || len(devices) >= 5 {
			return nil, errDeviceConflict
		}
		return devices, nil
	}
	kept := make([]authenticator, 0, len(devices))
	for _, device := range devices {
		if device.ID != req.ID {
			kept = append(kept, device)
		}
	}
	if len(kept) == 0 || len(kept) == len(devices) {
		return nil, errDeviceConflict
	}
	return kept, nil
}

func (h *TOTPHandler) Authenticators(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	ws, err := tenancy.Workspace(c)
	user, parseErr := uuid.Parse(c.GetString("user_id"))
	if err != nil || parseErr != nil || user == uuid.Nil {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	action := c.Param("action")
	var req authenticatorRequest
	if c.Request.Method == http.MethodPost && c.ShouldBindJSON(&req) != nil {
		c.AbortWithStatus(http.StatusBadRequest)
		return
	}
	db := config.DB
	if db == nil || config.GetDatabase() == nil || config.GetDatabase().DB == nil {
		c.AbortWithStatus(http.StatusServiceUnavailable)
		return
	}
	var result gin.H
	err = tenancy.InWorkspace(c.Request.Context(), db, ws, func(tx *gorm.DB) error {
		var method sharedmodels.MFAMethod
		q := tx.Where("workspace_id = ? AND client_id = ? AND method_type = ? AND enabled = ?", ws, user, "totp", true)
		if action != "" {
			q = q.Clauses(clause.Locking{Strength: "UPDATE"})
		}
		err := q.First(&method).Error
		if errors.Is(err, gorm.ErrRecordNotFound) && action == "" {
			result = gin.H{"devices": []gin.H{}}
			return nil
		}
		if err != nil {
			return err
		}
		devices, pending, err := readAuthenticators(&method)
		if err != nil {
			return err
		}
		switch action {
		case "":
			list := make([]gin.H, 0, len(devices))
			for _, d := range devices {
				list = append(list, gin.H{"id": d.ID, "name": d.Name})
			}
			result = gin.H{"devices": list}
			return nil
		case "begin":
			name := strings.TrimSpace(req.Name)
			if name == "" || len(name) > 64 || len(devices) >= 5 {
				return errDeviceConflict
			}
			for _, d := range devices {
				if strings.EqualFold(name, d.Name) {
					return errDeviceConflict
				}
			}
			key, err := h.Service.GenerateSecret(name, "AuthSec")
			if err != nil {
				return err
			}
			encrypted, err := utils.EncryptString(key.Secret())
			if err != nil {
				return err
			}
			qr, err := h.Service.GenerateQRCode(key, 256)
			if err != nil {
				return err
			}
			pending = &pendingAuthenticator{Device: authenticator{ID: uuid.NewString(), Name: name, Encrypted: encrypted}, Expires: time.Now().Add(5 * time.Minute)}
			result = gin.H{"id": pending.Device.ID, "qr_code": base64.StdEncoding.EncodeToString(qr)}
		case "confirm", "remove":
			devices, err = req.authorizingDevices(action, devices, pending)
			if err != nil {
				return err
			}
			valid, handled := guardSecondFactor(c, ws.String(), user, lockout.TOTP, func() (int64, bool) {
				if action == "confirm" {
					if _, ok := matchAuthenticator([]authenticator{pending.Device}, req.NewCode); !ok {
						return -1, false
					}
				}
				return matchAuthenticator(devices, req.Code)
			})
			if handled || !valid {
				return errDeviceVerification
			}
			if action == "confirm" {
				devices = append(devices, pending.Device)
			}
			pending = nil
			result = gin.H{"success": true}
		default:
			return gorm.ErrRecordNotFound
		}
		return storeAuthenticators(tx, &method, devices, pending)
	})
	if c.Writer.Written() {
		return
	}
	if err != nil {
		switch {
		case errors.Is(err, errDeviceVerification):
			c.JSON(400, gin.H{"error": "invalid_device_code"})
		case errors.Is(err, errDeviceConflict):
			c.JSON(409, gin.H{"error": "device_conflict"})
		case errors.Is(err, gorm.ErrRecordNotFound):
			c.AbortWithStatus(404)
		default:
			c.AbortWithStatus(500)
		}
		return
	}
	if action == "confirm" || action == "remove" {
		middlewares.AuditAuthentication(c, user.String(), "totp", "device_"+action, true, map[string]any{"device_id": req.ID})
	}
	c.JSON(200, result)
}

var errDeviceConflict = errors.New("invalid authenticator change")
var errDeviceVerification = errors.New("authenticator verification failed")
