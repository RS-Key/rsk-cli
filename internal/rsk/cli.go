// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

package rsk

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// Main runs the CLI and returns the process status: 0 success, 1 failure, 2 usage
// or a refused fuse operation, 130 interrupted.
func (a *App) Main(ctx context.Context, args []string) int {
	root := a.command()
	root.SetArgs(args)
	root.SetOut(a.Out)
	root.SetErr(a.Err)

	cmd, err := root.ExecuteContextC(ctx)
	if err == nil {
		return 0
	}

	if ctx.Err() != nil {
		a.notef("interrupted")
		return 130
	}

	if failure, ok := errors.AsType[*commandError](err); ok {
		if exit, ok := errors.AsType[*exitError](failure.err); ok {
			if exit.msg != "" {
				a.notef("%s", exit.msg)
			}

			return exit.code
		}

		// Library and I/O errors can carry text a device chose.
		a.notef("error: %s", sanitize(failure.err.Error()))

		return 1
	}

	a.notef("usage: %s\n%s: error: %v", cmd.UseLine(), cmd.CommandPath(), err)

	return 2
}

// commandError marks errors from a command body; everything else cobra returns
// is a usage error.
type commandError struct{ err error }

func (e *commandError) Error() string { return e.err.Error() }

type runner func(ctx context.Context, args []string) error

func leaf(use, short string, positional cobra.PositionalArgs, run runner) *cobra.Command {
	return &cobra.Command{
		Use:   use,
		Short: short,
		Args:  positional,
		RunE: func(cmd *cobra.Command, args []string) error {
			err := run(cmd.Context(), args)
			if err == nil {
				return nil
			}

			if _, ok := errors.AsType[*usageError](err); ok {
				return err
			}

			return &commandError{err}
		},
	}
}

func group(use, short string, children ...*cobra.Command) *cobra.Command {
	cmd := &cobra.Command{
		Use:   use,
		Short: short,
		RunE: func(_ *cobra.Command, args []string) error {
			if len(args) > 0 {
				return usagef("invalid choice: %q", args[0])
			}

			return usagef("a command is required")
		},
	}
	cmd.AddCommand(children...)

	return cmd
}

// choice is a flag restricted to a fixed set of values.
type choice struct {
	value   *string
	allowed []string
}

func (c choice) String() string {
	if c.value == nil {
		return ""
	}

	return *c.value
}

func (c choice) Type() string { return "{" + strings.Join(c.allowed, ",") + "}" }

func (c choice) Set(v string) error {
	if !slices.Contains(c.allowed, v) {
		return fmt.Errorf("choose from %s", strings.Join(c.allowed, ", "))
	}

	*c.value = v

	return nil
}

func choiceFlag(flags *pflag.FlagSet, name, value, usage string, allowed ...string) *string {
	flags.Var(choice{&value, allowed}, name, usage)
	return &value
}

func sortedNames(names map[string]byte) []string { return slices.Sorted(maps.Keys(names)) }

func oneOf(allowed ...string) cobra.PositionalArgs {
	return func(_ *cobra.Command, args []string) error {
		if len(args) != 1 || !slices.Contains(allowed, args[0]) {
			return usagef("expected one of: %s", strings.Join(allowed, ", "))
		}

		return nil
	}
}

func pinFlag(cmd *cobra.Command) *string {
	return cmd.Flags().String("pin", "", "FIDO2 PIN (prompted if omitted)")
}

// optional returns nil for a flag the user did not pass.
func optional[T any](cmd *cobra.Command, name string, value *T) *T {
	if !cmd.Flags().Changed(name) {
		return nil
	}

	return value
}

func (a *App) command() *cobra.Command {
	root := group("rsk", "RS-Key device CLI",
		a.statusCommand(), a.inventoryCommand(), a.identifyCommand(), a.backupCommand(), a.pairCommand(),
		a.lockCommand(), a.flashCommand(), a.secureBootCommand(), a.otpCommand(), a.fidoCommand(),
		a.ledCommand(), a.hwCommand(), a.openpgpCommand(), a.rebootCommand(), a.auditCommand(),
		a.offboardCommand(), a.benchCommand(), a.storageCommand(), a.themeCommand())
	root.Long = "RS-Key device CLI — status, fleet inventory, seed backup, primary+backup pairing,\n" +
		"seed lock, verified flashing, secure boot, OTP, FIDO, LED, hardware wiring, display\n" +
		"themes, OpenPGP, reboot, audit, offboard, identify."
	root.Version = version
	root.SetVersionTemplate("rsk {{.Version}}\n")
	root.SilenceErrors = true
	root.SilenceUsage = true
	root.CompletionOptions.DisableDefaultCmd = true

	return root
}

func (a *App) statusCommand() *cobra.Command {
	var asJSON bool

	cmd := leaf("status", "device summary (FIDO + secure boot)", cobra.NoArgs,
		func(ctx context.Context, _ []string) error { return a.status(ctx, asJSON) })
	cmd.Flags().BoolVar(&asJSON, "json", false, "machine-readable output")

	return cmd
}

func (a *App) inventoryCommand() *cobra.Command {
	var (
		asJSON    bool
		pin       *string
		expectKey string
	)

	list := leaf("list", "one record per attached key", cobra.NoArgs,
		func(ctx context.Context, _ []string) error { return a.inventoryList(ctx, asJSON) })
	list.Flags().BoolVar(&asJSON, "json", false, "one JSON object per line")

	verify := leaf("verify", "challenge the device to prove its identity", cobra.NoArgs,
		func(ctx context.Context, _ []string) error { return a.inventoryVerify(ctx, *pin, expectKey) })
	pin = pinFlag(verify)
	verify.Flags().StringVar(&expectKey, "expect-key", "", "16-hex fingerprint or full hex SEC1 public key")

	return group("inventory", "fleet inventory and identity check", list, verify)
}

func (a *App) identifyCommand() *cobra.Command {
	var repeat int

	cmd := leaf("identify", "wink every attached key in turn", cobra.NoArgs,
		func(ctx context.Context, _ []string) error { return a.identify(ctx, repeat) })
	cmd.Flags().IntVar(&repeat, "repeat", 1, "winks per key")

	return cmd
}

func shareFlags(cmd *cobra.Command, opts *shareOptions, schemes ...string) *string {
	scheme := choiceFlag(cmd.Flags(), "scheme", schemeBIP39, "encoding", schemes...)
	cmd.Flags().IntVar(&opts.threshold, "threshold", 2, "SLIP-39 shares needed")
	cmd.Flags().IntVar(&opts.shares, "shares", 3, "SLIP-39 shares made")

	return scheme
}

func (a *App) backupCommand() *cobra.Command {
	var (
		opts                               shareOptions
		exportScheme, restoreScheme        *string
		exportPIN, restorePIN, finalizePIN *string
		mnemonic                           string
	)

	export := leaf("export", "read the seed and print it as a phrase", cobra.NoArgs,
		func(ctx context.Context, _ []string) error {
			opts.scheme = *exportScheme
			return a.backupExport(ctx, *exportPIN, opts)
		})
	exportScheme = shareFlags(export, &opts, schemeBIP39, schemeSLIP39)
	exportPIN = pinFlag(export)

	restore := leaf("restore", "write a seed back", cobra.NoArgs,
		func(ctx context.Context, _ []string) error {
			return a.backupRestore(ctx, *restorePIN, *restoreScheme, mnemonic)
		})
	restoreScheme = choiceFlag(restore.Flags(), "scheme", schemeBIP39, "encoding", schemeBIP39, schemeSLIP39)
	restore.Flags().StringVar(&mnemonic, "mnemonic", "", "BIP-39 phrase (prompted if omitted; argv is visible to others)")
	restorePIN = pinFlag(restore)

	finalize := leaf("finalize", "seal the export window", cobra.NoArgs,
		func(ctx context.Context, _ []string) error { return a.backupFinalize(ctx, *finalizePIN) })
	finalizePIN = pinFlag(finalize)

	return group("backup", "FIDO seed backup", export, restore, finalize,
		leaf("status", "export window state", cobra.NoArgs,
			func(ctx context.Context, _ []string) error { return a.backupStatus(ctx) }))
}

func (a *App) pairCommand() *cobra.Command {
	var asJSON bool

	cmd := leaf("pair", "set up a primary and a backup key", cobra.NoArgs,
		func(ctx context.Context, _ []string) error { return a.pair(ctx, asJSON) })
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the pair record as JSON")

	return cmd
}

func lockKeyFlags(cmd *cobra.Command, opts *lockKeyOptions) *string {
	scheme := choiceFlag(cmd.Flags(), "scheme", schemeBIP39, "lock key encoding", schemeBIP39, schemeSLIP39, schemeHex)
	cmd.Flags().StringVar(&opts.mnemonic, "mnemonic", "", "BIP-39 phrase (prompted if omitted)")
	cmd.Flags().StringVar(&opts.keyHex, "key-hex", "", "lock key as 64 hex characters")

	return scheme
}

func (a *App) lockCommand() *cobra.Command {
	var (
		share                       shareOptions
		unlockKey, disableKey       lockKeyOptions
		keyOut                      string
		enablePIN, disablePIN       *string
		enableScheme                *string
		unlockScheme, disableScheme *string
	)

	enable := leaf("enable", "encrypt the seed under a new lock key", cobra.NoArgs,
		func(ctx context.Context, _ []string) error {
			share.scheme = *enableScheme
			return a.lockEnable(ctx, *enablePIN, share, keyOut)
		})
	enableScheme = shareFlags(enable, &share, schemeBIP39, schemeSLIP39, schemeHex)
	enable.Flags().StringVar(&keyOut, "key-out", "", "also write the key hex to a new 0600 file")
	enablePIN = pinFlag(enable)

	unlock := leaf("unlock", "unlock until power-off", cobra.NoArgs,
		func(ctx context.Context, _ []string) error {
			unlockKey.scheme = *unlockScheme
			return a.lockUnlock(ctx, unlockKey)
		})
	unlockScheme = lockKeyFlags(unlock, &unlockKey)

	disable := leaf("disable", "remove the lock", cobra.NoArgs,
		func(ctx context.Context, _ []string) error {
			disableKey.scheme = *disableScheme
			return a.lockDisable(ctx, *disablePIN, disableKey)
		})
	disableScheme = lockKeyFlags(disable, &disableKey)
	disablePIN = pinFlag(disable)

	return group("lock", "FIDO seed soft lock", enable, unlock, disable,
		leaf("status", "lock state", cobra.NoArgs,
			func(ctx context.Context, _ []string) error { return a.lockStatus(ctx) }))
}

func (a *App) flashCommand() *cobra.Command {
	var dry, local bool

	cmd := leaf("flash <uf2>", "verify a release .uf2, then write it over BOOTSEL", cobra.ExactArgs(1),
		func(ctx context.Context, args []string) error { return a.flash(ctx, args[0], dry, local) })
	cmd.Flags().BoolVar(&dry, "dry-run", false, "verify only, and print the picotool commands")
	cmd.Flags().BoolVar(&local, "local-build", false, "an image you built yourself: skip every release check (warns)")

	return cmd
}

func parseSlot(text string) (int, error) {
	var slot int
	if _, err := fmt.Sscanf(text+"\n", "%d\n", &slot); err != nil {
		return 0, usagef("invalid slot %q", text)
	}

	return slot, nil
}

func (a *App) secureBootCommand() *cobra.Command {
	var loadSlot, rotateSlot int

	dryRun := func(cmd *cobra.Command) *bool {
		return cmd.Flags().Bool("dry-run", false, "print the picotool commands without running them")
	}

	var loadDry, revokeDry, rotateDry *bool

	load := leaf("load-key <otp.json>", "A: bootkey fingerprint + KEY_VALID", cobra.ExactArgs(1),
		func(ctx context.Context, args []string) error {
			return a.secureBootLoadKey(ctx, args[0], loadSlot, *loadDry)
		})
	load.Flags().IntVar(&loadSlot, "slot", 0, "boot-key slot to provision (0..3)")
	loadDry = dryRun(load)

	revoke := leaf("revoke <slot>", "revoke one boot-key slot (KEY_INVALID)", cobra.ExactArgs(1),
		func(ctx context.Context, args []string) error {
			slot, err := parseSlot(args[0])
			if err != nil {
				return err
			}

			return a.secureBootRevoke(ctx, slot, *revokeDry)
		})
	revokeDry = dryRun(revoke)

	var rotate *cobra.Command

	rotate = leaf("rotate <otp.json>", "guided key rotation", cobra.ExactArgs(1),
		func(ctx context.Context, args []string) error {
			return a.secureBootRotate(ctx, args[0], optional(rotate, "slot", &rotateSlot), *rotateDry)
		})
	rotate.Flags().IntVar(&rotateSlot, "slot", 0, "target free slot (default: next free)")
	rotateDry = dryRun(rotate)

	stage := func(name, short string, run func(context.Context, bool) error) *cobra.Command {
		var dry *bool

		cmd := leaf(name, short, cobra.NoArgs, func(ctx context.Context, _ []string) error { return run(ctx, *dry) })
		dry = dryRun(cmd)

		return cmd
	}

	return group("secure-boot", "secure-boot provisioning + key rotation (IRREVERSIBLE)",
		leaf("status", "read the current secure-boot OTP state", cobra.NoArgs,
			func(ctx context.Context, _ []string) error { return a.secureBootStatus(ctx) }),
		load, revoke, rotate,
		stage("harden", "B: debug disables + glitch detector", a.secureBootHarden),
		stage("enable", "C: SECURE_BOOT_ENABLE, the enforcement bit", a.secureBootEnable),
		stage("lock", "D: revoke other slots + read-only key pages", a.secureBootLock))
}

func (a *App) otpCommand() *cobra.Command {
	stage := func(name, short, usage string, run func(context.Context, bool) error) *cobra.Command {
		var dry bool

		cmd := leaf(name, short, cobra.NoArgs, func(ctx context.Context, _ []string) error { return run(ctx, dry) })
		cmd.Flags().BoolVar(&dry, "dry-run", false, usage)

		return cmd
	}

	return group("otp", "OTP-MKEK provisioning (IRREVERSIBLE)",
		stage("burn", "burn DEVK+MKEK+chaff into OTP page 58 (BOOTSEL)", "preflight only, no writes", a.otpBurn),
		leaf("status", "read automatic page-58 sealing status", cobra.NoArgs,
			func(ctx context.Context, _ []string) error { return a.otpStatus(ctx) }),
		stage("lock-page58", "legacy service command; new firmware seals automatically",
			"connect + SELECT only", a.otpLockPage58),
		stage("rollback-require", "fuse ROLLBACK_REQUIRED from firmware (CCID; anti-rollback)",
			"connect + report state only", a.otpRollbackRequire))
}

func (a *App) fidoCommand() *cobra.Command {
	var (
		setPIN, listPIN, policyPIN *string
		newPIN                     string
		policy                     pinPolicyOptions
		minLength                  uint
		policyCmd                  *cobra.Command
	)

	set := leaf("set-pin", "set or change the FIDO2 clientPIN", cobra.NoArgs,
		func(ctx context.Context, _ []string) error { return a.fidoSetPIN(ctx, *setPIN, newPIN) })
	setPIN = set.Flags().String("pin", "", "current FIDO2 PIN, when changing (prompted if omitted)")
	set.Flags().StringVar(&newPIN, "new-pin", "", "new FIDO2 PIN (prompted, with confirmation, if omitted)")

	list := leaf("list-passkeys", "list discoverable credentials", cobra.NoArgs,
		func(ctx context.Context, _ []string) error { return a.fidoListPasskeys(ctx, *listPIN) })
	listPIN = pinFlag(list)

	policyCmd = leaf("pin-policy", "show or strengthen the FIDO2 PIN policy", cobra.NoArgs,
		func(ctx context.Context, _ []string) error {
			policy.minLength = optional(policyCmd, "min-length", &minLength)
			if policy.minLength != nil && (minLength < 4 || minLength > 63) {
				return usagef("--min-length must be 4-63")
			}

			return a.fidoPINPolicy(ctx, *policyPIN, policy)
		})
	policyPIN = pinFlag(policyCmd)
	policyCmd.Flags().UintVar(&minLength, "min-length", 0, "minimum PIN length, 4-63")
	policyCmd.Flags().StringArrayVar(&policy.rpIDs, "rp-id", nil, "RP allowed to read the PIN policy (repeatable)")
	policyCmd.Flags().BoolVar(&policy.forceChange, "force-change", false, "require changing the current PIN")
	policyCmd.Flags().BoolVar(&policy.complexity, "complexity", false, "reject trivial PINs until factory reset")

	return group("fido", "FIDO2 management (set PIN, list passkeys, attestation)",
		set, list, policyCmd, a.attestationCommand())
}

func required(cmd *cobra.Command, names ...string) {
	for _, name := range names {
		if err := cmd.MarkFlagRequired(name); err != nil {
			panic(err) // a misspelled flag name in this file
		}
	}
}

func (a *App) attestationCommand() *cobra.Command {
	var (
		key, chain                   string
		clearAll                     bool
		importPIN, clearPIN, rpIDPIN *string
	)

	importCmd := leaf("import", "install the P-256 org key and certificate chain", cobra.NoArgs,
		func(ctx context.Context, _ []string) error { return a.attestationImport(ctx, *importPIN, key, chain) })
	importCmd.Flags().StringVar(&key, "key", "", "P-256 private key (PEM)")
	importCmd.Flags().StringVar(&chain, "chain", "", "cert chain, leaf first (PEM or concatenated DER)")
	required(importCmd, "key", "chain")
	importPIN = pinFlag(importCmd)

	clearCmd := leaf("clear", "remove only the P-256 org attestation", cobra.NoArgs,
		func(ctx context.Context, _ []string) error { return a.attestationClear(ctx, *clearPIN) })
	clearPIN = pinFlag(clearCmd)

	rpIDs := leaf("set-rpids [rp-id...]", "set the RPs that get vendor-facilitated (type 1) EA", cobra.ArbitraryArgs,
		func(ctx context.Context, args []string) error {
			return a.attestationSetRPIDs(ctx, *rpIDPIN, args, clearAll)
		})
	rpIDs.Flags().BoolVar(&clearAll, "clear", false, "remove every listed RP")
	rpIDPIN = pinFlag(rpIDs)

	return group("attestation", "org attestation key/chain (enterprise)",
		a.pqCommands(), importCmd, clearCmd,
		leaf("status", "show the P-256 org attestation status", cobra.NoArgs,
			func(ctx context.Context, _ []string) error { return a.attestationStatus(ctx) }),
		rpIDs)
}

func (a *App) pqCommands() *cobra.Command {
	var (
		out, challenge, cert             string
		requestPIN, installPIN, clearPIN *string
	)

	request := leaf("request", "generate a pending key and prove possession", cobra.NoArgs,
		func(ctx context.Context, _ []string) error { return a.pqRequest(ctx, *requestPIN, challenge, out) })
	request.Flags().StringVar(&out, "out", "", "new public CBOR request file")
	request.Flags().StringVar(&challenge, "challenge", "", "32 random bytes from the issuer")
	required(request, "out", "challenge")
	requestPIN = pinFlag(request)

	install := leaf("install", "activate the pending key with an issued leaf", cobra.NoArgs,
		func(ctx context.Context, _ []string) error { return a.pqInstallCert(ctx, *installPIN, cert) })
	install.Flags().StringVar(&cert, "cert", "", "ML-DSA-44 leaf in PEM or DER")
	required(install, "cert")
	installPIN = pinFlag(install)

	clearCmd := leaf("clear", "remove active and pending PQ identities", cobra.NoArgs,
		func(ctx context.Context, _ []string) error { return a.pqClear(ctx, *clearPIN) })
	clearPIN = pinFlag(clearCmd)

	return group("pq", "manage an ML-DSA-44 enterprise identity", request, install, clearCmd,
		leaf("status", "check for an installed PQ certificate", cobra.NoArgs,
			func(ctx context.Context, _ []string) error { return a.pqStatus(ctx) }))
}

func transportFlag(cmd *cobra.Command) *string {
	return choiceFlag(cmd.Flags(), "transport", "ccid", "ccid (PC/SC) or fido (CTAPHID, when pcscd cannot reach the card)",
		"ccid", "fido")
}

func (a *App) ledCommand() *cobra.Command {
	var (
		opts                   ledOptions
		brightness, speed      int
		pin, status, transport *string
		color, effect          *string
		cmd                    *cobra.Command
	)

	cmd = leaf("led", "LED color/brightness/effect customisation", cobra.NoArgs,
		func(ctx context.Context, _ []string) error {
			opts.status = slices.Index(ledStatuses, *status)
			opts.color, opts.effect = *color, *effect
			opts.brightness = optional(cmd, "brightness", &brightness)
			opts.speed = optional(cmd, "speed", &speed)
			opts.overFIDO = *transport == "fido"

			return a.led(ctx, opts, *pin)
		})
	flags := cmd.Flags()
	status = choiceFlag(flags, "status", "idle", "which status to change", slices.Sorted(slices.Values(ledStatuses))...)
	flags.IntVar(&brightness, "brightness", 0, "per-channel brightness, 0-255 (0 = off)")
	color = choiceFlag(flags, "color", "", "color for --status", sortedNames(ledColors)...)
	effect = choiceFlag(flags, "effect", "", "visual effect for --status", sortedNames(ledEffects)...)
	flags.IntVar(&speed, "speed", 0, "effect speed, 0-255 (0 = built-in default)")
	flags.BoolVar(&opts.steady, "steady", false, "solid color, no blinking")
	flags.BoolVar(&opts.blink, "blink", false, "restore status blinking")
	cmd.MarkFlagsMutuallyExclusive("steady", "blink")
	flags.BoolVar(&opts.get, "get", false, "read the current config")

	transport = transportFlag(cmd)
	pin = pinFlag(cmd)

	return cmd
}

func (a *App) hwCommand() *cobra.Command {
	var (
		opts                            hwOptions
		ledPin, ledNum, touch           int
		manufacturer, product, firmware string
		driver, order, transport, pin   *string
		cmd                             *cobra.Command
	)

	cmd = leaf("hw", "device hardware + USB-identity config via the phy record", cobra.NoArgs,
		func(ctx context.Context, _ []string) error {
			opts.ledPin = optional(cmd, "led-pin", &ledPin)
			opts.ledNum = optional(cmd, "led-num", &ledNum)
			opts.touchTimeout = optional(cmd, "touch-timeout", &touch)
			opts.manufacturer = optional(cmd, "manufacturer", &manufacturer)
			opts.product = optional(cmd, "product", &product)
			opts.firmware = optional(cmd, "firmware-version", &firmware)
			opts.ledDriver, opts.ledOrder = *driver, *order
			opts.overFIDO = *transport == "fido"

			return a.hw(ctx, opts, *pin)
		})
	flags := cmd.Flags()
	flags.IntVar(&ledPin, "led-pin", 0, "WS2812/gpio data GPIO, 0-29")
	driver = choiceFlag(flags, "led-driver", "", "LED backend", sortedNames(ledDrivers)...)
	order = choiceFlag(flags, "led-order", "", "WS2812 wire byte order", sortedNames(ledOrders)...)
	flags.IntVar(&ledNum, "led-num", 0, "number of addressable LEDs, 1-255")
	flags.IntVar(&touch, "touch-timeout", 0, "touch-wait timeout in seconds, 10-255")
	flags.StringVar(&manufacturer, "manufacturer", "", "USB iManufacturer string (up to 30 bytes)")
	flags.StringVar(&product, "product", "", "USB iProduct string (up to 30 bytes)")
	flags.StringVar(&firmware, "firmware-version", "", "reported firmware version: info, default, or X.Y.Z (0-255 each)")
	flags.BoolVar(&opts.get, "get", false, "read the current phy config and exit")
	flags.BoolVar(&opts.noReboot, "no-reboot", false, "don't reboot after writing")

	transport = transportFlag(cmd)
	pin = pinFlag(cmd)

	return cmd
}

func (a *App) openpgpCommand() *cobra.Command {
	return group("openpgp", "OpenPGP applet utilities",
		leaf("reset", "factory-reset OpenPGP to default PINs (DESTRUCTIVE)", cobra.NoArgs,
			func(ctx context.Context, _ []string) error { return a.openpgpReset(ctx, true) }))
}

func (a *App) rebootCommand() *cobra.Command {
	return leaf("reboot {bootsel,app}", "reboot the device over CCID", oneOf("bootsel", "app"),
		func(ctx context.Context, args []string) error { return a.reboot(ctx, args[0]) })
}

func (a *App) auditCommand() *cobra.Command {
	var expectKey string

	withPIN := func(name, short string, run func(context.Context, string) error) *cobra.Command {
		var pin *string

		cmd := leaf(name, short, cobra.NoArgs, func(ctx context.Context, _ []string) error { return run(ctx, *pin) })
		pin = pinFlag(cmd)

		return cmd
	}

	verify := withPIN("verify", "check the chain and a fresh signed checkpoint",
		func(ctx context.Context, pin string) error { return a.auditVerify(ctx, pin, expectKey) })
	verify.Flags().StringVar(&expectKey, "expect-key", "", "16-hex fingerprint or full hex SEC1 public key")

	return group("audit", "tamper-evident audit journal",
		withPIN("log", "print the journal", a.auditLog),
		verify,
		leaf("status", "is journalling on", cobra.NoArgs,
			func(ctx context.Context, _ []string) error { return a.auditStatus(ctx) }),
		withPIN("enable", "turn journalling on", func(ctx context.Context, pin string) error {
			return a.auditSet(ctx, pin, auditEnable, "enable")
		}),
		withPIN("disable", "turn journalling off", func(ctx context.Context, pin string) error {
			return a.auditSet(ctx, pin, auditDisable, "disable")
		}))
}

func (a *App) offboardCommand() *cobra.Command {
	var (
		report, verify, expectKey string
		noReceipt                 bool
	)

	cmd := leaf("offboard", "reset applets, retaining PIV F9, with signed receipt (DESTRUCTIVE)", cobra.NoArgs,
		func(ctx context.Context, _ []string) error {
			if verify != "" {
				return a.offboardVerify(verify, expectKey)
			}

			return a.offboard(ctx, report, noReceipt)
		})
	cmd.Flags().StringVar(&report, "report", "", "receipt path (default offboard-<serial>-<time>.json)")
	cmd.Flags().StringVar(&verify, "verify", "", "re-check a saved receipt offline instead of wiping")
	cmd.Flags().StringVar(&expectKey, "expect-key", "", "with --verify: 16-hex fingerprint or full hex SEC1 pubkey")
	cmd.Flags().BoolVar(&noReceipt, "no-receipt", false, "wipe only: no journal preflight, no receipt")

	return cmd
}

func (a *App) benchCommand() *cobra.Command {
	var (
		warmup      int
		save, label string
		compare     bool
		cmd         *cobra.Command
	)

	names := slices.Sorted(maps.Keys(benchPrimitives))

	cmd = leaf("bench [primitive | --compare BASELINE.json CANDIDATE.json]",
		"on-device crypto latency, needs a --features bench image",
		func(cmd *cobra.Command, args []string) error {
			if compare {
				return cobra.ExactArgs(2)(cmd, args)
			}

			if len(args) == 0 {
				return nil
			}

			return oneOf(names...)(cmd, args)
		},
		func(ctx context.Context, args []string) error {
			switch {
			case compare:
				return a.benchCompare(args[0], args[1])
			case len(args) == 0:
				return quit("give a primitive (%s) or --compare A.json B.json", strings.Join(names, "|"))
			default:
				return a.bench(ctx, args[0], warmup, save, optional(cmd, "label", &label))
			}
		})
	cmd.Flags().IntVar(&warmup, "warmup", 1, "samples dropped from the warm stats")
	cmd.Flags().StringVar(&save, "save", "", "write the summary as JSON")
	cmd.Flags().StringVar(&label, "label", "", "annotation stored with --save")
	cmd.Flags().BoolVar(&compare, "compare", false, "print an A/B verdict between two saved summaries (no device)")

	return cmd
}

func (a *App) storageCommand() *cobra.Command {
	return leaf("storage {status,initialize,import-legacy}", "authenticated storage state and attended setup",
		oneOf("status", "initialize", "import-legacy"),
		func(ctx context.Context, args []string) error { return a.storage(ctx, args[0]) })
}

func (a *App) themeCommand() *cobra.Command {
	var check bool

	upload := leaf("upload <file>", "replace the Custom palette with a JSON file", cobra.ExactArgs(1),
		func(ctx context.Context, args []string) error { return a.themeUpload(ctx, args[0], check) })
	upload.Flags().BoolVar(&check, "check", false, "validate offline without opening a key")

	return group("theme", "manage the trusted display's Custom palette",
		leaf("example", "print a JSON palette to edit", cobra.NoArgs,
			func(context.Context, []string) error { return a.printTheme(themeExample) }),
		leaf("show", "print the stored Custom palette as JSON", cobra.NoArgs,
			func(ctx context.Context, _ []string) error { return a.themeShow(ctx) }),
		upload)
}
