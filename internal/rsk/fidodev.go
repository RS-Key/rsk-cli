// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/telesma-app/ctap/authenticator"
	hidbackend "github.com/telesma-app/ctap/backend/hid"
	"github.com/telesma-app/ctap/client"
	"github.com/telesma-app/ctap/crypto"
	"github.com/telesma-app/ctap/protocol"
	ctaptransport "github.com/telesma-app/ctap/transport"
	"github.com/telesma-app/ctap/transport/ctaphid"
	"github.com/telesma-app/hid"
)

const (
	// exchangeTimeout covers the 30 s presence window plus flash garbage collection.
	exchangeTimeout = 120 * time.Second

	// Firmware from this bcdDevice on moved its vendor command out of the CTAP 2.1
	// prototype range.
	vendor52Release = 0x0c1b
	legacyVendor    = protocol.Command(0x41)
	currentVendor   = protocol.Command(0x52)

	vendorMSE             = 0x01
	vendorExport          = 0x02
	vendorLoad            = 0x03
	vendorFinalize        = 0x04
	vendorState           = 0x05
	vendorUnlock          = 0x06
	vendorAuditRead       = 0x07
	vendorAuditCheckpoint = 0x08
	vendorAttImport       = 0x09
	vendorAttClear        = 0x0a
	vendorAttState        = 0x0b
	vendorConfigWrite     = 0x0c
	vendorConfigRead      = 0x0d
	vendorAuditConfig     = 0x0e
	vendorPQGenerate      = 0x10
	vendorPQStage         = 0x11
	vendorPQInstall       = 0x12
	vendorPQClear         = 0x13
	vendorPQStatus        = 0x14

	configTargetPHY     = 1
	configTargetLED     = 2
	configTargetTheme   = 3
	configTargetVersion = 4

	stOK               = byte(ctaptransport.CTAP2_OK)
	stInvalidCommand   = byte(ctaptransport.CTAP1_ERR_INVALID_COMMAND)
	stMissingParameter = byte(ctaptransport.CTAP2_ERR_MISSING_PARAMETER)
	stOperationDenied  = byte(ctaptransport.CTAP2_ERR_OPERATION_DENIED)
	stKeyStoreFull     = byte(ctaptransport.CTAP2_ERR_KEY_STORE_FULL)
	stNotAllowed       = byte(ctaptransport.CTAP2_ERR_NOT_ALLOWED)
	stPINRequired      = byte(ctaptransport.CTAP2_ERR_PUAT_REQUIRED)
	stNotLocked        = byte(ctaptransport.CTAP2_ERR_INTEGRITY_FAILURE)
)

type hidInfo struct {
	Path    string
	Product *string
	Serial  *string
	Release uint16
}

type fidoTransport interface {
	ctaptransport.Device
	Wink(ctx context.Context) error
	InitResponse() ctaphid.InitResponse
}

func listHID(ctx context.Context) ([]hidInfo, error) {
	var (
		found []hidInfo
		errs  []error
	)

	for info, err := range hidbackend.Devices(ctx) {
		if info == nil {
			errs = append(errs, err)
			continue
		}

		found = append(found, newHIDInfo(info))
	}

	// One unreadable endpoint must not hide the ones that answered.
	if len(found) == 0 {
		return nil, errors.Join(errs...)
	}

	// hid lists Linux devices in readdir order; make "the first key" stable.
	slices.SortFunc(found, func(x, y hidInfo) int { return strings.Compare(x.Path, y.Path) })

	return found, nil
}

func newHIDInfo(info *hid.DeviceInfo) hidInfo {
	return hidInfo{
		Path:    info.Path,
		Product: info.ProductStr.Value,
		Serial:  info.SerialNbr.Value,
		Release: info.ReleaseNbr,
	}
}

func openHID(ctx context.Context, path string) (fidoTransport, error) {
	transport, err := hidbackend.Open(ctx, path)
	if err != nil {
		return nil, err
	}

	return timedTransport{transport}, nil
}

// timedTransport gives every CBOR exchange a deadline.
type timedTransport struct{ fidoTransport }

func (t timedTransport) CBOR(ctx context.Context, data []byte) (ctaptransport.CBORResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, exchangeTimeout)
	defer cancel()

	return t.fidoTransport.CBOR(ctx, data)
}

func (a *App) findFIDO(ctx context.Context, exclusive bool) (hidInfo, error) {
	found, err := a.ListHID(ctx)
	if err != nil {
		return hidInfo{}, die("cannot list HID devices: %v", err)
	}

	if len(found) == 0 {
		return hidInfo{}, die("no FIDO HID device found (usage page 0xF1D0)")
	}

	if exclusive && len(found) > 1 {
		return hidInfo{}, die("%d FIDO HID devices attached — this command needs exactly one, "+
			"so it cannot act on the wrong device; unplug the others and retry", len(found))
	}

	return found[0], nil
}

// connectFIDO opens a session. exclusive refuses to guess between two keys; every
// destructive or identity-bearing command passes it.
func (a *App) connectFIDO(ctx context.Context, exclusive bool) (*fidoSession, error) {
	info, err := a.findFIDO(ctx, exclusive)
	if err != nil {
		return nil, err
	}

	s, err := a.openSession(ctx, info)
	if err != nil {
		return nil, die("cannot open the FIDO HID device: %v", err)
	}

	return s, nil
}

func (a *App) openSession(ctx context.Context, info hidInfo) (*fidoSession, error) {
	initCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	transport, err := a.OpenHID(initCtx, info.Path)
	if err != nil {
		return nil, err
	}

	device, err := authenticator.New(initCtx, transport)
	if err != nil {
		_ = transport.Close()
		return nil, fmt.Errorf("cannot read authenticatorGetInfo: %w", err)
	}

	return &fidoSession{app: a, device: device, release: info.Release}, nil
}

// connectAuthenticator opens the high-level library device used by `rsk fido`.
func (a *App) connectAuthenticator(ctx context.Context, exclusive bool) (*authenticator.Device, error) {
	s, err := a.connectFIDO(ctx, exclusive)
	if err != nil {
		return nil, err
	}

	if info, _ := s.device.GetInfoCached(); !slices.Contains(info.Versions, protocol.FIDO_2_0) {
		s.Close()
		return nil, die("device does not advertise FIDO2")
	}

	return s.device, nil
}

type fidoSession struct {
	app     *App
	device  *authenticator.Device
	release uint16 // USB bcdDevice
}

func (s *fidoSession) Close() { _ = s.device.Close() }

var (
	ctapEnc = func() cbor.EncMode {
		mode, err := cbor.CTAP2EncOptions().EncMode()
		if err != nil {
			panic(err)
		}

		return mode
	}()

	// looseDec tolerates what a counterfeit or old device may send.
	looseDec = func() cbor.DecMode {
		mode, err := cbor.DecOptions{
			UTF8:            cbor.UTF8DecodeInvalid,
			IntDec:          cbor.IntDecConvertSignedOrFail,
			MaxNestedLevels: 32,
		}.DecMode()
		if err != nil {
			panic(err)
		}

		return mode
	}()
)

func encodeCBOR(v any) []byte {
	b, err := ctapEnc.Marshal(v)
	if err != nil {
		panic(fmt.Sprintf("rsk: encode CBOR: %v", err)) // only package-built values get here
	}

	return b
}

// fields is a CTAP map with integer keys.
type fields map[int]any

// reply is a decoded vendor response; nil when the body was empty or no map.
type reply map[int64]any

func toReply(v any) reply {
	m, ok := v.(map[any]any)
	if !ok {
		return nil
	}

	out := make(reply, len(m))

	for k, v := range m {
		if key, ok := k.(int64); ok {
			out[key] = v
		}
	}

	return out
}

func (r reply) has(key int64) bool { _, ok := r[key]; return ok }

func (r reply) bytes(key int64) ([]byte, bool) {
	b, ok := r[key].([]byte)
	return b, ok
}

func (r reply) uint32(key int64) (uint32, bool) {
	n, ok := r[key].(int64)
	if !ok || n < 0 || n > 0xffffffff {
		return 0, false
	}

	return uint32(n), true
}

// truthy coerces a device value to a bool, so a spoofed type never reaches the
// terminal.
func (r reply) truthy(key int64) bool {
	switch v := r[key].(type) {
	case nil:
		return false
	case bool:
		return v
	case int64:
		return v != 0
	case []byte:
		return len(v) > 0
	case string:
		return v != ""
	default:
		return true
	}
}

// deviceStatus separates a status returned by the device from a transport failure.
func deviceStatus(err error) (byte, error) {
	if status, ok := ctapStatus(err); ok {
		return status, nil
	}

	return stOK, err
}

func (s *fidoSession) vendorCommand() (protocol.Command, error) {
	switch {
	case s.release == 0:
		return 0, errors.New("vendor command unavailable: cannot read USB bcdDevice")
	case s.release >= vendor52Release:
		return currentVendor, nil
	default:
		return legacyVendor, nil
	}
}

// vendor never retries a rejected request with the other command byte.
func (s *fidoSession) vendor(ctx context.Context, request fields) (byte, reply, error) {
	command, err := s.vendorCommand()
	if err != nil {
		return 0, nil, err
	}

	data, err := s.device.VendorCommand(ctx, command, encodeCBOR(request))
	status, failure := deviceStatus(err)

	// The library refuses 0x41 on a foreign key, where it is credentialManagement.
	if status == stInvalidCommand || errors.Is(err, client.ErrNotVendorCommand) {
		return 0, nil, fmt.Errorf("vendor command %#02x rejected: check firmware and USB bcdDevice", byte(command))
	}

	if err := failure; err != nil || status != stOK || len(data) == 0 {
		return status, nil, err
	}

	var decoded any
	if _, err := looseDec.UnmarshalFirst(data, &decoded); err != nil {
		return 0, nil, fmt.Errorf("malformed vendor response: %w", err)
	}

	return stOK, toReply(decoded), nil
}

// hasPIN reports whether a clientPIN is set, or nil when getInfo is unreadable.
func (s *fidoSession) hasPIN(ctx context.Context) *bool {
	info, err := s.device.GetInfo(ctx)
	if err != nil {
		return nil
	}

	return new(info.Options[protocol.OptionClientPIN])
}

func (s *fidoSession) resolvePIN(ctx context.Context, flag string, required bool) (string, error) {
	return s.app.resolvePIN(ctx, flag, s.hasPIN(ctx), "FIDO2 PIN: ", required)
}

func ctapStatus(err error) (byte, bool) {
	ctapErr, ok := errors.AsType[*ctaptransport.CTAPError](err)
	if !ok {
		return 0, false
	}

	return byte(ctapErr.StatusCode), true
}

// configToken gets a pinUvAuthToken with the acfg permission. RS-Key lists protocol
// two first, so the library picks it.
func (s *fidoSession) configToken(ctx context.Context, pin string) ([]byte, error) {
	token, err := s.device.GetPinUvAuthTokenUsingPIN(ctx, pin, protocol.PermissionAuthenticatorConfiguration, "")
	if status, ok := ctapStatus(err); ok {
		return nil, die("getPinUvAuthToken failed: %#x (wrong PIN? do not guess)", status)
	}

	if err != nil {
		return nil, die("getPinUvAuthToken failed: %v", err)
	}

	// The library returns the token unchecked, and crypto.Authenticate slices it
	// to 32 bytes without looking.
	if len(token) != 32 {
		return nil, die("device returned a %d-byte pinUvAuthToken, expected 32", len(token))
	}

	return token, nil
}

func pinUvMessage(command, subcommand byte, tail ...[]byte) []byte {
	message := make([]byte, 32, 64)
	for i := range message {
		message[i] = 0xff
	}

	return append(append(message, command, subcommand), slices.Concat(tail...)...)
}

// gated builds a vendor request, authorised by pin when there is one. msePub is
// required for EXPORT and must be nil otherwise.
func (s *fidoSession) gated(ctx context.Context, subcommand byte, params fields, pin string, msePub []byte) (fields, error) {
	request := fields{1: subcommand}

	if subcommand == vendorExport {
		if len(msePub) != 65 {
			return nil, die("seed export requires its MSE public key")
		}

		request[5] = msePub
	}

	var raw []byte

	if params != nil {
		request[2] = params
		raw = encodeCBOR(params)
	}

	if pin != "" {
		command, err := s.vendorCommand()
		if err != nil {
			return nil, err
		}

		token, err := s.configToken(ctx, pin)
		if err != nil {
			return nil, err
		}
		defer clear(token)

		request[3] = 2
		request[4] = crypto.Authenticate(protocol.PinUvAuthProtocolTwo, token,
			pinUvMessage(byte(command), subcommand, raw, msePub))
	}

	return request, nil
}

func (s *fidoSession) gatedVendor(ctx context.Context, subcommand byte, params fields, pin string) (byte, reply, error) {
	request, err := s.gated(ctx, subcommand, params, pin, nil)
	if err != nil {
		return 0, nil, err
	}

	return s.vendor(ctx, request)
}

func (s *fidoSession) vendorConfig(ctx context.Context, pin string, id protocol.VendorCommandID, params map[uint64]any) (byte, error) {
	token, err := s.configToken(ctx, pin)
	if err != nil {
		return 0, err
	}
	defer clear(token)

	return deviceStatus(s.device.VendorPrototypeConfig(ctx, token, id, params))
}

func diePINRequired(status byte) error {
	if status == stPINRequired {
		return die("device requires a PIN — pass --pin or enter it when prompted")
	}

	return nil
}

func dieTouchDenied(status byte) error {
	if status == stOperationDenied {
		return die("denied — no touch within 30 s; press the button when the LED blinks")
	}

	return nil
}

// dieGated maps the refusals every gated command shares.
func dieGated(status byte) error {
	if err := diePINRequired(status); err != nil {
		return err
	}

	return dieTouchDenied(status)
}
