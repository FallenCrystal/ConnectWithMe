package commands

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"

	"ConnectWithMe/core/config"
	"ConnectWithMe/core/registry"
	"ConnectWithMe/templates"
	"github.com/spf13/cobra"
)

type targetPlatform struct {
	OS   string
	Arch string
}

func (p targetPlatform) binaryName() string {
	name := fmt.Sprintf("cwm-%s-%s", p.OS, p.Arch)
	if p.OS == "windows" {
		name += ".exe"
	}
	return name
}

type bundleJSONError struct {
	Error       string              `json:"error"`
	Diagnostics []config.Diagnostic `json:"diagnostics"`
}

type bundleJSONOutput struct {
	OutDir   string   `json:"out_dir"`
	Profile  string   `json:"profile"`
	Binaries []string `json:"binaries"`
	Assets   []string `json:"assets"`
	Scripts  []string `json:"scripts"`
}

func newBundleCmd(opts *rootOptions) *cobra.Command {
	var profileFlag string
	var paramFlags []string
	var paramFile string
	var includeFlags []string
	var nameFlag string
	var outDir string
	var platformsFlag string
	var binaryDir string

	cmd := &cobra.Command{
		Use:   "bundle",
		Short: "生成面向普通用户的跨平台双击即用发放包",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			emitErr := func(code int, msg string, diags []config.Diagnostic) error {
				if diags == nil {
					diags = []config.Diagnostic{}
				}
				if opts.format == formatJSON {
					_ = writeIndentedJSON(cmd.OutOrStdout(), bundleJSONError{
						Error:       msg,
						Diagnostics: diags,
					})
					return &exitError{code: code, printed: true}
				}
				for _, d := range diags {
					fmt.Fprintln(cmd.ErrOrStderr(), d.String())
				}
				if len(diags) == 0 {
					fmt.Fprintln(cmd.ErrOrStderr(), msg)
				}
				return &exitError{code: code, printed: true}
			}

			// Step 1: Validate required flags and parse params / platforms.
			if strings.TrimSpace(profileFlag) == "" {
				return emitErr(2, "--profile is required", nil)
			}
			if strings.TrimSpace(outDir) == "" {
				return emitErr(2, "--out is required", nil)
			}

			params, err := parseParamAssignments(paramFlags)
			if err != nil {
				return emitErr(2, err.Error(), nil)
			}

			if strings.TrimSpace(platformsFlag) == "" {
				platformsFlag = goruntime.GOOS + "/" + goruntime.GOARCH
			}
			platforms, err := parsePlatforms(platformsFlag)
			if err != nil {
				return emitErr(2, err.Error(), nil)
			}

			// Step 2: Run full 7-stage config.Load validation.
			loadRes, err := config.Load(config.LoadOptions{
				ProfilePath:    profileFlag,
				Params:         params,
				ParamFile:      paramFile,
				EnvLookup:      os.LookupEnv,
				BuiltinFS:      templates.FS,
				Registry:       registry.Default(),
				CheckPrivilege: isPrivileged,
			})
			if err != nil {
				code := 2
				if errors.Is(err, config.ErrPrivilegeRequired) {
					code = 3
				}
				return emitErr(code, err.Error(), diagnosticsOrFallback(err, profileFlag))
			}

			// Step 4 pre-check: ensure binary sources are valid before creating output files.
			type binaryCopyPlan struct {
				src     string
				dstName string
			}
			var binPlans []binaryCopyPlan
			if binaryDir == "" {
				if len(platforms) != 1 || platforms[0].OS != goruntime.GOOS || platforms[0].Arch != goruntime.GOARCH {
					return emitErr(2, fmt.Sprintf("--binary-dir is required when bundling non-host platforms (%s)", platformsFlag), nil)
				}
				exePath, err := os.Executable()
				if err != nil {
					return emitErr(1, fmt.Sprintf("resolve current executable: %v", err), nil)
				}
				binPlans = append(binPlans, binaryCopyPlan{
					src:     exePath,
					dstName: platforms[0].binaryName(),
				})
			} else {
				for _, p := range platforms {
					binName := p.binaryName()
					srcPath := filepath.Join(binaryDir, binName)
					info, err := os.Stat(srcPath)
					if err != nil || !info.Mode().IsRegular() {
						return emitErr(2, fmt.Sprintf("missing platform binary %s in --binary-dir %s", binName, binaryDir), nil)
					}
					binPlans = append(binPlans, binaryCopyPlan{
						src:     srcPath,
						dstName: binName,
					})
				}
			}

			// Step 3: Create output directory.
			if err := os.MkdirAll(outDir, 0o755); err != nil {
				return emitErr(1, fmt.Sprintf("create bundle output directory %s: %v", outDir, err), nil)
			}
			absOutDir, err := filepath.Abs(outDir)
			if err != nil {
				absOutDir = outDir
			}

			// Step 4: Copy binaries with 0755 permissions and os.SameFile guard.
			binaries := make([]string, 0, len(binPlans))
			for _, bp := range binPlans {
				dstPath := filepath.Join(absOutDir, bp.dstName)
				if err := copyFileWithGuard(bp.src, dstPath, 0o755); err != nil {
					return emitErr(1, fmt.Sprintf("copy binary %s: %v", bp.dstName, err), nil)
				}
				binaries = append(binaries, bp.dstName)
			}

			// Step 5: Maintain shared reserved/allocated bundle filename set.
			hasWindows := hasPlatformOS(platforms, "windows")
			hasDarwin := hasPlatformOS(platforms, "darwin")
			hasLinux := hasPlatformOS(platforms, "linux")

			usedNames := map[string]bool{
				"profile.jsonc": true,
				"README.txt":    true,
			}
			if hasWindows {
				usedNames["start-windows.bat"] = true
			}
			if hasDarwin {
				usedNames["start-macos.command"] = true
			}
			if hasLinux {
				usedNames["start-linux.sh"] = true
			}
			for _, binName := range binaries {
				usedNames[binName] = true
			}

			type copiedAssetRecord struct {
				absPath string
				info    os.FileInfo
				relName string
			}
			var dedupRecords []copiedAssetRecord
			copiedAssets := make([]string, 0)

			allocateName := func(base string) string {
				clean := filepath.Base(base)
				if clean == "" || clean == "." || clean == ".." {
					clean = "asset"
				}
				if !usedNames[clean] {
					usedNames[clean] = true
					return clean
				}
				for idx := 1; ; idx++ {
					cand := fmt.Sprintf("%d_%s", idx, clean)
					if !usedNames[cand] {
						usedNames[cand] = true
						return cand
					}
				}
			}

			copyAssetDedup := func(srcPath string) (string, error) {
				absSrc, err := filepath.Abs(srcPath)
				if err != nil {
					absSrc = filepath.Clean(srcPath)
				}
				srcInfo, err := os.Stat(absSrc)
				if err != nil {
					return "", &exitError{code: 2, err: fmt.Errorf("missing asset file %s: %w", absSrc, err)}
				}
				if !srcInfo.Mode().IsRegular() {
					return "", &exitError{code: 2, err: fmt.Errorf("asset path %s is not a regular file", absSrc)}
				}

				for _, rec := range dedupRecords {
					if rec.absPath == absSrc || os.SameFile(rec.info, srcInfo) {
						return rec.relName, nil
					}
				}

				relName := allocateName(filepath.Base(absSrc))
				dstPath := filepath.Join(absOutDir, relName)
				mode := os.FileMode(0o644)
				if isKeyAsset(absSrc) {
					mode = 0o600
				}
				if err := copyFileWithGuard(absSrc, dstPath, mode); err != nil {
					return "", &exitError{code: 1, err: fmt.Errorf("copy asset %s: %w", absSrc, err)}
				}
				dedupRecords = append(dedupRecords, copiedAssetRecord{
					absPath: absSrc,
					info:    srcInfo,
					relName: relName,
				})
				copiedAssets = append(copiedAssets, relName)
				return relName, nil
			}

			// Step 6: Collect & copy cwm-file-path assets.
			rewrites := make(map[string]string)
			for _, ref := range loadRes.CollectFilePaths() {
				relName, err := copyAssetDedup(ref.ResolvedAbs)
				if err != nil {
					var ee *exitError
					if errors.As(err, &ee) {
						return emitErr(ee.code, ee.Error(), nil)
					}
					return emitErr(1, err.Error(), nil)
				}
				rewrites[ref.JSONPointer] = "./" + relName
			}

			// Step 7: Copy --include files.
			for _, inc := range includeFlags {
				if _, err := copyAssetDedup(inc); err != nil {
					var ee *exitError
					if errors.As(err, &ee) {
						return emitErr(ee.code, ee.Error(), nil)
					}
					return emitErr(1, err.Error(), nil)
				}
			}

			// Step 8: Write resolved profile.jsonc.
			bundleJSON, err := loadRes.ResolvedBundleJSON(rewrites, nameFlag)
			if err != nil {
				return emitErr(1, fmt.Sprintf("build resolved bundle profile: %v", err), nil)
			}
			bundleProfilePath := filepath.Join(absOutDir, "profile.jsonc")
			if err := os.WriteFile(bundleProfilePath, appendNewline(bundleJSON), 0o644); err != nil {
				return emitErr(1, fmt.Sprintf("write %s: %v", bundleProfilePath, err), nil)
			}

			// Step 9: Write startup scripts only for OSes present in --platforms.
			scripts := make([]string, 0, 3)

			if hasWindows {
				winBin := pickPlatformBinary(platforms, "windows", "cwm-windows-amd64.exe")
				winScript := strings.Join([]string{
					"@echo off",
					"chcp 65001 >nul",
					"cd /d \"%~dp0\"",
					winBin + ` up --profile profile.jsonc --log-file logs\cwm.log`,
					"echo.",
					`echo 程序已退出（退出码 %ERRORLEVEL%）。完整日志位于 logs\cwm.log`,
					"pause",
					"",
				}, "\r\n")
				winScriptPath := filepath.Join(absOutDir, "start-windows.bat")
				if err := os.WriteFile(winScriptPath, []byte(winScript), 0o644); err != nil {
					return emitErr(1, fmt.Sprintf("write %s: %v", winScriptPath, err), nil)
				}
				scripts = append(scripts, "start-windows.bat")
			}

			if hasDarwin {
				macBin := pickPlatformBinary(platforms, "darwin", "cwm-darwin-arm64")
				macScript := strings.Join([]string{
					"#!/bin/sh",
					"cd \"$(dirname \"$0\")\"",
					"./" + macBin + " up --profile profile.jsonc --log-file logs/cwm.log",
					"code=$?",
					"echo",
					"echo \"程序已退出（退出码 $code）。完整日志位于 logs/cwm.log\"",
					"printf \"按回车键关闭窗口...\"",
					"read _",
					"exit $code",
					"",
				}, "\n")
				macScriptPath := filepath.Join(absOutDir, "start-macos.command")
				if err := os.WriteFile(macScriptPath, []byte(macScript), 0o755); err != nil {
					return emitErr(1, fmt.Sprintf("write %s: %v", macScriptPath, err), nil)
				}
				if err := os.Chmod(macScriptPath, 0o755); err != nil {
					return emitErr(1, fmt.Sprintf("chmod %s: %v", macScriptPath, err), nil)
				}
				scripts = append(scripts, "start-macos.command")
			}

			if hasLinux {
				linuxBin := pickPlatformBinary(platforms, "linux", "cwm-linux-amd64")
				linuxScript := strings.Join([]string{
					"#!/bin/sh",
					"cd \"$(dirname \"$0\")\"",
					"./" + linuxBin + " up --profile profile.jsonc --log-file logs/cwm.log",
					"code=$?",
					"echo",
					"echo \"程序已退出（退出码 $code）。完整日志位于 logs/cwm.log\"",
					"printf \"按回车键关闭窗口...\"",
					"read _",
					"exit $code",
					"",
				}, "\n")
				linuxScriptPath := filepath.Join(absOutDir, "start-linux.sh")
				if err := os.WriteFile(linuxScriptPath, []byte(linuxScript), 0o755); err != nil {
					return emitErr(1, fmt.Sprintf("write %s: %v", linuxScriptPath, err), nil)
				}
				if err := os.Chmod(linuxScriptPath, 0o755); err != nil {
					return emitErr(1, fmt.Sprintf("chmod %s: %v", linuxScriptPath, err), nil)
				}
				scripts = append(scripts, "start-linux.sh")
			}

			// Step 10: Write README.txt with all 4 mandatory notices (06 §3.3).
			displayName := nameFlag
			if displayName == "" && loadRes.Root.ProfileMeta != nil {
				displayName = loadRes.Root.ProfileMeta.Name
			}
			if displayName == "" {
				displayName = "ConnectWithMe Bundle"
			}
			desc := ""
			if loadRes.Root.ProfileMeta != nil {
				desc = loadRes.Root.ProfileMeta.Description
			}
			readmePath := filepath.Join(absOutDir, "README.txt")
			readmeContent := buildBundleReadme(displayName, desc, len(loadRes.Networks), hasWindows, hasDarwin, hasLinux)
			if err := os.WriteFile(readmePath, []byte(readmeContent), 0o644); err != nil {
				return emitErr(1, fmt.Sprintf("write %s: %v", readmePath, err), nil)
			}

			// Step 11: Emit output.
			if opts.format == formatJSON {
				if err := writeIndentedJSON(cmd.OutOrStdout(), bundleJSONOutput{
					OutDir:   absOutDir,
					Profile:  bundleProfilePath,
					Binaries: binaries,
					Assets:   copiedAssets,
					Scripts:  scripts,
				}); err != nil {
					return &exitError{code: 1, err: err}
				}
				return nil
			}

			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "Bundle created: %s (%s)\n", absOutDir, displayName)
			fmt.Fprintf(out, "  profile:  %s\n", bundleProfilePath)
			fmt.Fprintf(out, "  binaries: %s\n", strings.Join(binaries, ", "))
			if len(copiedAssets) > 0 {
				fmt.Fprintf(out, "  assets:   %s\n", strings.Join(copiedAssets, ", "))
			}
			if len(scripts) > 0 {
				fmt.Fprintf(out, "  scripts:  %s\n", strings.Join(scripts, ", "))
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&profileFlag, "profile", "c", "", "Profile JSONC 文件路径（必填）")
	cmd.Flags().StringArrayVarP(&paramFlags, "param", "p", nil, "固化进输出 profile 的参数 (key=value，可重复)")
	cmd.Flags().StringVar(&paramFile, "param-file", "", "参数文件路径 (JSON/JSONC 或 key=value)")
	cmd.Flags().StringArrayVar(&includeFlags, "include", nil, "附带复制进发放包的额外文件（可重复）")
	cmd.Flags().StringVar(&nameFlag, "name", "", "发放包显示名称（覆盖 profile_meta.name）")
	cmd.Flags().StringVar(&outDir, "out", "", "发放包输出目录（必填）")
	cmd.Flags().StringVar(&platformsFlag, "platforms", "", "目标平台列表，逗号分隔 os/arch（默认当前平台）")
	cmd.Flags().StringVar(&binaryDir, "binary-dir", "", "各平台 cwm-<os>-<arch>[.exe] 二进制所在目录")
	return cmd
}

func parsePlatforms(raw string) ([]targetPlatform, error) {
	parts := strings.Split(raw, ",")
	seen := make(map[string]bool)
	out := make([]targetPlatform, 0, len(parts))
	for _, part := range parts {
		item := strings.TrimSpace(part)
		if item == "" {
			continue
		}
		osName, archName, ok := strings.Cut(item, "/")
		if !ok || osName == "" || archName == "" || strings.Contains(archName, "/") {
			return nil, fmt.Errorf("invalid platform %q in --platforms (expected goos/goarch)", item)
		}
		key := osName + "/" + archName
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, targetPlatform{OS: osName, Arch: archName})
	}
	if len(out) == 0 {
		return nil, errors.New("--platforms must specify at least one goos/goarch target")
	}
	return out, nil
}

func hasPlatformOS(platforms []targetPlatform, osName string) bool {
	for _, p := range platforms {
		if p.OS == osName {
			return true
		}
	}
	return false
}

func pickPlatformBinary(platforms []targetPlatform, osName, fallback string) string {
	var firstMatch string
	for _, p := range platforms {
		if p.OS != osName {
			continue
		}
		if firstMatch == "" {
			firstMatch = p.binaryName()
		}
		if (osName == "darwin" && p.Arch == "arm64") || (osName != "darwin" && p.Arch == "amd64") {
			return p.binaryName()
		}
	}
	if firstMatch != "" {
		return firstMatch
	}
	return fallback
}

func isKeyAsset(path string) bool {
	lower := strings.ToLower(path)
	return strings.HasSuffix(lower, ".cwmkey") || strings.HasSuffix(lower, ".key") || strings.HasSuffix(lower, "_key.pem")
}

func copyFileWithGuard(srcPath, dstPath string, mode os.FileMode) error {
	srcInfo, err := os.Stat(srcPath)
	if err != nil {
		return err
	}
	if dstInfo, err := os.Stat(dstPath); err == nil {
		if os.SameFile(srcInfo, dstInfo) {
			return nil
		}
	}

	in, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Chmod(mode); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func buildBundleReadme(displayName, description string, networkCount int, hasWindows, hasDarwin, hasLinux bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "ConnectWithMe 发放包 — %s\n", displayName)
	fmt.Fprintln(&b, "==================================================")
	if description != "" {
		fmt.Fprintf(&b, "配置说明: %s\n", description)
	}
	fmt.Fprintf(&b, "网络数量: %d\n\n", networkCount)

	fmt.Fprintln(&b, "启动方式:")
	if hasWindows {
		fmt.Fprintln(&b, "  - Windows: 双击运行 start-windows.bat")
	}
	if hasDarwin {
		fmt.Fprintln(&b, "  - macOS:   双击运行 start-macos.command")
	}
	if hasLinux {
		fmt.Fprintln(&b, "  - Linux:   运行 ./start-linux.sh")
	}
	if !hasWindows && !hasDarwin && !hasLinux {
		fmt.Fprintln(&b, "  - 运行对应平台可执行文件并传入: up --profile profile.jsonc --log-file logs/cwm.log")
	}
	fmt.Fprintln(&b)

	fmt.Fprintln(&b, "重要安全与排障提示:")
	fmt.Fprintln(&b, "1. 密钥文件等同于你的身份（例如 .cwmkey），请妥善保管，不要分享给别人；")
	fmt.Fprintln(&b, "   如果密钥不慎丢失或泄露，请立即联系房主吊销（revoke）并重新发放。")
	fmt.Fprintln(&b, "2. macOS 首次运行可能被系统 Gatekeeper 拦截（程序未签名）：")
	fmt.Fprintln(&b, "   请在 Finder 中右键点击 start-macos.command -> 打开；")
	fmt.Fprintln(&b, "   或在终端对本目录执行: xattr -dr com.apple.quarantine <本发放包目录>")
	fmt.Fprintln(&b, "3. Windows 首次运行可能弹出 SmartScreen 警告：")
	fmt.Fprintln(&b, "   请点击“更多信息” -> “仍要运行”。")
	fmt.Fprintln(&b, "4. 如遇到无法连接或异常退出，请将 logs/cwm.log 完整日志文件发送给房主排查。")
	return b.String()
}
