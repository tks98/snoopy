package discover

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestMappedLibraries(t *testing.T) {
	f, err := os.Open("testdata/maps")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	got := MappedLibraries(f)
	want := []Mapping{
		{"/usr/lib/x86_64-linux-gnu/libssl.so.3", "7f3e1d200000-7f3e1d222000", false},
		{"/usr/lib/x86_64-linux-gnu/libgnutls.so.30.37.1", "7f3e1d400000-7f3e1d5c0000", false},
		{"/opt/my app/lib/libnspr4.so", "7f3e1d600000-7f3e1d640000", false},
		{"/usr/lib/x86_64-linux-gnu/libwolfssl.so.42.0.0", "7f3e1d740000-7f3e1d780000", false},
		{"/usr/lib/x86_64-linux-gnu/libmbedtls.so.14", "7f3e1d790000-7f3e1d7a0000", false},
		{"/usr/local/lib/libs2n.so.1", "7f3e1d7a0000-7f3e1d7c0000", false},
		{"/tmp/libssl.so.1.1", "7f3e1d800000-7f3e1d840000", true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
}

func TestGoMinorVersion(t *testing.T) {
	for v, want := range map[string]int{
		"go1.22.3": 22, "go1.17": 17, "go1.25rc1": 25, "devel go1.26-abc": 0, "": 0,
	} {
		if got := goMinorVersion(v); got != want {
			t.Errorf("goMinorVersion(%q) = %d, want %d", v, got, want)
		}
	}
}

func TestFindReturns(t *testing.T) {
	// push rbp; mov rbp,rsp; pop rbp; ret; xor eax,eax; ret
	x86 := []byte{0x55, 0x48, 0x89, 0xe5, 0x5d, 0xc3, 0x31, 0xc0, 0xc3}
	got, err := FindReturns(elf.EM_X86_64, x86)
	if err != nil || !reflect.DeepEqual(got, []uint64{5, 8}) {
		t.Errorf("x86: got %v, %v", got, err)
	}

	// nop; ret; mov x0, #0; ret
	arm := le32(0xd503201f, 0xd65f03c0, 0xd2800000, 0xd65f03c0)
	got, err = FindReturns(elf.EM_AARCH64, arm)
	if err != nil || !reflect.DeepEqual(got, []uint64{4, 12}) {
		t.Errorf("arm64: got %v, %v", got, err)
	}

	if _, err := FindReturns(elf.EM_X86_64, []byte{0x90, 0x90}); err == nil {
		t.Error("expected an error for code without returns")
	}
}

func le32(words ...uint32) []byte {
	b := make([]byte, 4*len(words))
	for i, w := range words {
		binary.LittleEndian.PutUint32(b[4*i:], w)
	}
	return b
}

// buildGoFixture compiles testdata/gotls for the given architecture.
func buildGoFixture(t testing.TB, goarch string, strip bool) string {
	t.Helper()
	ldflags := ""
	if strip {
		ldflags = "-s -w"
	}
	return buildFixture(t, "./testdata/gotls", ldflags, "GOARCH="+goarch, "CGO_ENABLED=0")
}

func buildFixture(t testing.TB, pkg, ldflags string, env ...string) string {
	t.Helper()
	if testing.Short() {
		t.Skip("builds a Go program")
	}
	out := filepath.Join(t.TempDir(), "fixture")
	cmd := exec.Command("go", "build", "-o", out, "-ldflags="+ldflags, pkg)
	cmd.Env = append(append(os.Environ(), "GOOS=linux"), env...)
	if msg, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, msg)
	}
	return out
}

// noLinuxCgo says why a cgo program for linux can't be built here, if it
// can't: elsewhere, the C compiler builds for its own system, and on linux
// it's the one go uses for cgo (CC, or gcc), which may not be installed.
func noLinuxCgo() string {
	if runtime.GOOS != "linux" {
		return "cgo builds for linux only on linux"
	}
	out, err := exec.Command("go", "env", "CC").Output()
	cc := strings.Fields(string(out))
	if err != nil || len(cc) == 0 {
		return "go env CC: no C compiler"
	}
	if _, err := exec.LookPath(cc[0]); err != nil {
		return "no C compiler for cgo: " + err.Error()
	}
	return ""
}

// Stripped binaries are located through .gopclntab. It must agree with the
// symbol table, also for cgo programs, whose C code precedes Go's in .text.
func TestPclntabMatchesSymtab(t *testing.T) {
	builds := map[string]func(t *testing.T) string{
		"amd64": func(t *testing.T) string { return buildGoFixture(t, "amd64", false) },
		"arm64": func(t *testing.T) string { return buildGoFixture(t, "arm64", false) },
		"cgo-external": func(t *testing.T) string {
			if reason := noLinuxCgo(); reason != "" {
				if os.Getenv("SNOOPY_TEST_STRICT") == "1" {
					t.Fatalf("%s (and SNOOPY_TEST_STRICT=1)", reason)
				}
				t.Skip(reason)
			}
			return buildFixture(t, "./testdata/gotlscgo", "-linkmode=external", "CGO_ENABLED=1")
		},
	}
	for name, build := range builds {
		t.Run(name, func(t *testing.T) {
			f, err := elf.Open(build(t))
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			// Go 1.26 no longer records runtime.text in the pclntab header,
			// so it comes from the moduledata.
			syms, err := f.Symbols()
			if err != nil {
				t.Fatal(err)
			}
			i := slices.IndexFunc(syms, func(s elf.Symbol) bool { return s.Name == "runtime.text" })
			if i < 0 {
				t.Fatal("no runtime.text symbol")
			}
			text := syms[i].Value
			pcln := f.Section(".gopclntab")
			data, err := pcln.Data()
			if err != nil {
				t.Fatal(err)
			}
			if got, ok := moduledataTextStart(f, pcln.Addr, data); !ok || got != text {
				t.Errorf("moduledata's text is %#x (found: %v), runtime.text %#x", got, ok, text)
			}
			for _, fn := range []string{goReadFunc, goWriteFunc} {
				s1, e1, err := symtabBounds(f, fn)
				if err != nil {
					t.Fatal(err)
				}
				s2, e2, err := pclntabBounds(f, fn)
				if err != nil {
					t.Fatal(err)
				}
				// pclntab's end includes the alignment padding after the function.
				if s1 != s2 || e2 < e1 || e2-e1 >= 32 {
					t.Errorf("%s: symtab [%#x, %#x), pclntab [%#x, %#x)", fn, s1, e1, s2, e2)
				}
			}
		})
	}
}

func TestGoBodyOffset(t *testing.T) {
	for _, tc := range []struct {
		name    string
		machine elf.Machine
		code    []byte
		want    uint64 // 0: must be rejected
	}{
		// CMP RSP, [R14+0x10]; JBE; PUSH RBP
		{"x86", elf.EM_X86_64, []byte{0x49, 0x3b, 0x66, 0x10, 0x0f, 0x86, 0x7a, 0x03, 0x00, 0x00, 0x55}, 10},
		// LEA R12, [RSP-0x48]; CMP R12, [R14+0x10]; JBE; PUSH RBP
		{"x86 large frame", elf.EM_X86_64, []byte{0x4c, 0x8d, 0x64, 0x24, 0xb8, 0x4d, 0x3b, 0x66, 0x10, 0x0f, 0x86, 0x93, 0x07, 0x00, 0x00, 0x55}, 15},
		// MOVD 16(R28), R16; CMP R16, RSP; BLS; MOVD.W R30, -112(RSP)
		{"arm64", elf.EM_AARCH64, le32(0xf9400b90, 0xeb3063ff, 0x54001909, 0xf8190ffe), 12},
		// MOVD 16(R28), R16; SUB $80, RSP, R17; CMP R16, R17; BLS
		{"arm64 large frame", elf.EM_AARCH64, le32(0xf9400b90, 0xd10143f1, 0xeb10023f, 0x540033c9), 16},
		// Mid-function code: MOV RDX, [RSP+0x80]; NOP
		{"x86 mid-function", elf.EM_X86_64, []byte{0x48, 0x8b, 0x94, 0x24, 0x80, 0x00, 0x00, 0x00, 0x90}, 0},
		// CMP RSP, [R14+0x10] without the branch
		{"x86 no branch", elf.EM_X86_64, []byte{0x49, 0x3b, 0x66, 0x10, 0x90}, 0},
		// NOP
		{"arm64 mid-function", elf.EM_AARCH64, le32(0xd503201f), 0},
		// MOVD 16(R28), R16; CMP R16, RSP; NOP
		{"arm64 no branch", elf.EM_AARCH64, le32(0xf9400b90, 0xeb3063ff, 0xd503201f), 0},
	} {
		got, err := goBodyOffset(tc.machine, tc.code)
		switch {
		case tc.want == 0 && err == nil:
			t.Errorf("%s: accepted code that doesn't start with a stack check", tc.name)
		case tc.want != 0 && err != nil:
			t.Errorf("%s: %v", tc.name, err)
		case got != tc.want:
			t.Errorf("%s: body at %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestFindGoFunc(t *testing.T) {
	for _, tc := range []struct {
		goarch string
		strip  bool
		ret    func([]byte) bool
	}{
		{"amd64", false, func(b []byte) bool { return b[0] == 0xc3 }},
		{"amd64", true, func(b []byte) bool { return b[0] == 0xc3 }},
		{"arm64", false, func(b []byte) bool { return binary.LittleEndian.Uint32(b) == 0xd65f03c0 }},
		{"arm64", true, func(b []byte) bool { return binary.LittleEndian.Uint32(b) == 0xd65f03c0 }},
	} {
		name := tc.goarch
		if tc.strip {
			name += "-stripped"
		}
		t.Run(name, func(t *testing.T) {
			path := buildGoFixture(t, tc.goarch, tc.strip)
			f, err := elf.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if tc.strip {
				if _, err := f.Symbols(); err == nil {
					t.Fatal("fixture still has a symbol table")
				}
			}

			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{goReadFunc, goWriteFunc} {
				fn, err := FindGoFunc(f, name)
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				if len(fn.Returns) == 0 {
					t.Fatalf("%s: no returns", name)
				}
				if fn.Body == 0 || fn.Body > 16 {
					t.Errorf("%s: stack check ends at %d", name, fn.Body)
				}
				// The offsets are file offsets: check the bytes there.
				for _, r := range fn.Returns {
					if !tc.ret(raw[fn.Offset+r:]) {
						t.Errorf("%s: no return instruction at file offset %#x", name, fn.Offset+r)
					}
				}
			}
			if _, err := FindGoFunc(f, "main.doesNotExist"); err == nil {
				t.Error("found a function that doesn't exist")
			}
		})
	}
}

func TestInspectGoBinary(t *testing.T) {
	path := buildGoFixture(t, runtime.GOARCH, false)
	targets, err := Inspect(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 1 || targets[0].Library != GoTLS || targets[0].Go == nil {
		t.Fatalf("got %+v", targets)
	}
	if targets[0].Go.Version != runtime.Version() {
		t.Errorf("version %q, want %q", targets[0].Go.Version, runtime.Version())
	}
}

func TestInspectOtherArchitecture(t *testing.T) {
	other := "arm64"
	if runtime.GOARCH == "arm64" {
		other = "amd64"
	}
	if _, err := Inspect(buildGoFixture(t, other, false)); err == nil {
		t.Error("expected an error for a foreign architecture")
	}
}

func TestInspectNonGoFiles(t *testing.T) {
	notELF := filepath.Join(t.TempDir(), "x")
	os.WriteFile(notELF, []byte("#!/bin/sh\n"), 0o755)
	if _, err := Inspect(notELF); err == nil {
		t.Error("expected an error for a non-ELF file")
	}

	for _, lib := range systemLibraries() {
		targets, err := Inspect(lib)
		if err != nil {
			t.Errorf("%s: %v", lib, err)
			continue
		}
		if len(targets) != 1 || targets[0].Library == GoTLS {
			t.Errorf("%s: got %+v", lib, targets)
		}
	}
}

func TestFind(t *testing.T) {
	path := buildGoFixture(t, runtime.GOARCH, true)
	targets, warnings, err := Find(Options{Extra: []string{path, path}, NoScan: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Errorf("warnings: %v", warnings)
	}
	found := 0
	for _, target := range targets {
		if target.Path == path {
			found++
		}
	}
	if found != 1 {
		t.Errorf("--lib target found %d times in %+v", found, targets)
	}

	if _, _, err := Find(Options{Extra: []string{"/does/not/exist"}}); err == nil {
		t.Error("expected an error for a missing --lib")
	}
	if _, _, err := Find(Options{PID: 1 << 30}); err == nil {
		t.Error("expected an error for a missing process")
	}

	notTLS := filepath.Join(t.TempDir(), "plain")
	os.WriteFile(notTLS, []byte("not a binary"), 0o644)
	_, warnings, err = Find(Options{Extra: []string{notTLS}, NoScan: true})
	if err != nil || len(warnings) != 1 {
		t.Errorf("want one warning for a non-TLS --lib, got %v, %v", warnings, err)
	}
}

func TestRustlsSymbols(t *testing.T) {
	for _, tc := range []struct {
		name        string
		read, write bool
	}{
		// From a rustls 0.23 build with rustc 1.99 (v0 mangling).
		{"_RNvXs2_NtNtCs1eO8RepwP5M_6rustls4conn10connectionNtB5_6ReaderNtNtNtCscoGKTY0KSTf_5alloc2io4read4Read4read", true, false},
		{"_RNvXs5_NtNtCs1eO8RepwP5M_6rustls4conn10connectionNtB5_6WriterNtNtNtCslpfLnFkgLmC_4core2io5write5Write5write", false, true},
		// Legacy mangling, older rustls and Rust.
		{"_ZN66_$LT$rustls..conn..connection..Reader$u20$as$u20$std..io..Read$GT$4read17h0123456789abcdefE", true, false},
		{"_ZN55_$LT$rustls..conn..Writer$u20$as$u20$std..io..Write$GT$5write17h0ee1e61402b1a37cE", false, true},
		// Other methods and types.
		{"_ZN66_$LT$rustls..conn..connection..Reader$u20$as$u20$std..io..Read$GT$10read_exact17h0123456789abcdefE", false, false},
		{"_RNvXs3_NtNtCs1eO8RepwP5M_6rustls4conn10connectionNtB5_6ReaderNtNtCscoGKTY0KSTf_5alloc2io7BufRead8fill_buf", false, false},
		{"_ZN58_$LT$std..io..buffered..BufReader$u20$as$u20$std..io..Read$GT$4read17h0123456789abcdefE", false, false},
	} {
		if got := rustlsRead.MatchString(tc.name); got != tc.read {
			t.Errorf("read %v for %s", got, tc.name)
		}
		if got := rustlsWrite.MatchString(tc.name); got != tc.write {
			t.Errorf("write %v for %s", got, tc.name)
		}
	}
}

func TestAwsLCSymbols(t *testing.T) {
	for name, want := range map[string]bool{
		// From aws-lc-sys 0.46 (aws-lc-rs 1.18), with rustls 0.23.
		"aws_lc_0_46_0_EVP_AEAD_CTX_open": true,
		"aws_lc_0_46_0_EVP_AEAD_CTX_seal": true,
		// Used for TLS 1.2; seal doesn't call it.
		"aws_lc_0_46_0_EVP_AEAD_CTX_seal_scatter": true,
		// Called by open: probing it too would show each record twice.
		"aws_lc_0_46_0_EVP_AEAD_CTX_open_gather": false,
		// BoringSSL's own, without the prefix, belong to its SSL_read.
		"EVP_AEAD_CTX_open": false,
	} {
		if got := awsLCAEAD.MatchString(name); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestRingSymbols(t *testing.T) {
	for name, want := range map[string]bool{
		// From ring 0.17.14, with rustls 0.23.
		"_RNvNtNtCs6Mth2B0oH5X_4ring4aead9algorithm12aes_gcm_seal":           true,
		"_RNvNtNtCs6Mth2B0oH5X_4ring4aead9algorithm12aes_gcm_open":           true,
		"_RNvNtNtCs6Mth2B0oH5X_4ring4aead9algorithm22chacha20_poly1305_seal": true,
		"_RNvNtNtCs6Mth2B0oH5X_4ring4aead9algorithm22chacha20_poly1305_open": true,
		"_ZN4ring4aead9algorithm12aes_gcm_seal17h0123456789abcdefE":          true,
		// Key setup, and the method that calls open.
		"_RNvNtNtCs6Mth2B0oH5X_4ring4aead9algorithm16aes_gcm_init_128":                    false,
		"_RNvMs_NtNtCs6Mth2B0oH5X_4ring4aead9algorithmNtB4_9Algorithm11open_within":       false,
		"_RNvNtNtCs6Mth2B0oH5X_4ring4aead9algorithm22chacha20_poly1305_init":              false,
		"_ZN4ring4aead9algorithm12aes_gcm_seal17h0123456789abcdefE.llvm.1234567890123456": false,
	} {
		if got := ringAEAD.MatchString(name); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
	for name, want := range map[string]bool{
		// From ring 0.16.20, with rustls 0.20.
		"_RNvNtNtCs4QT3yroOiQf_4ring4aead7aes_gcm12aes_gcm_seal":                       true,
		"_RNvNtNtCs4QT3yroOiQf_4ring4aead7aes_gcm12aes_gcm_open":                       true,
		"_RNvNtNtCs4QT3yroOiQf_4ring4aead17chacha20_poly130522chacha20_poly1305_open":  true,
		"_ZN4ring4aead17chacha20_poly130522chacha20_poly1305_seal17h0123456789abcdefE": true,
		"_RNvNvNtCs4QT3yroOiQf_4ring4aead12open_within_11open_within":                  false,
		"_RNvNtNtCs6Mth2B0oH5X_4ring4aead9algorithm12aes_gcm_seal":                     false, // 0.17's
		"_RNvNtNtNtCs6Mth2B0oH5X_4ring4aead7aes_gcm4seal":                              false, // 0.17's inner seal
	} {
		if got := ring016AEAD.MatchString(name); got != want {
			t.Errorf("ring 0.16: %s: %v", name, got)
		}
	}
}

// TestBoringSSLBinaries runs findBoringSSL on real binaries, which are too
// large to keep here, e.g. Chrome, Brave or Edge from their .deb packages:
//
//	SNOOPY_BORINGSSL_TEST=chrome=chrome.debug,brave go test -run BoringSSLBinaries ./internal/discover
//
// A debug file after "=" (from Chrome's debug-info zips) is checked against.
func TestBoringSSLBinaries(t *testing.T) {
	spec := os.Getenv("SNOOPY_BORINGSSL_TEST")
	if spec == "" {
		t.Skip("set SNOOPY_BORINGSSL_TEST to binaries to check")
	}
	for _, item := range strings.Split(spec, ",") {
		path, debug, _ := strings.Cut(item, "=")
		t.Run(filepath.Base(path), func(t *testing.T) {
			f, err := elf.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			got, err := findBoringSSL(f, nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("SSL_read %#x, SSL_write %#x, EVP_AEAD_CTX_seal %#x, EVP_AEAD_CTX_open %#x, AES-GCM openv %#x, ChaCha20 openv %#x",
				got["SSL_read"], got["SSL_write"], got["EVP_AEAD_CTX_seal"], got["EVP_AEAD_CTX_open"],
				got["aead_aes_gcm_openv_detached"], got["chacha20_poly1305_openv_detached"])
			if debug == "" {
				return
			}
			// The openv_detached methods only in BoringSSL that has them.
			required := []string{"SSL_read", "SSL_write", "EVP_AEAD_CTX_seal", "EVP_AEAD_CTX_open"}
			checked := 0
			for name, addr := range debugSymbols(t, debug) {
				if !slices.Contains(required, name) && openvFiles[name] == "" {
					continue
				}
				want, err := fileOffset(f, addr)
				if err != nil {
					t.Fatal(err)
				}
				if got[name] != want {
					t.Errorf("%s at %#x, debug symbols say %#x", name, got[name], want)
				}
				if slices.Contains(required, name) {
					checked++
				}
			}
			if checked != len(required) {
				t.Errorf("debug file has %d of the %d functions", checked, len(required))
			}
		})
	}
}

// debugSymbols returns the function addresses in an ELF debug file or a
// Breakpad symbol file (what Electron publishes; Chrome's are on
// chrome-symbols too). A C++ function file-local to its source, like
// BoringSSL's AEAD methods, is there by its name too, without its
// parameters.
func debugSymbols(t *testing.T, path string) map[string]uint64 {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]uint64{}
	sizes := map[string]uint64{}
	add := func(name string, addr, size uint64) {
		out[name] = addr
		short := name
		if m := mangledLocal.FindStringSubmatch(name); m != nil {
			if n, err := strconv.Atoi(m[1]); err == nil && len(m[0])+n <= len(name) {
				short = name[len(m[0]) : len(m[0])+n]
			}
		} else if i := strings.IndexByte(name, '('); i > 0 {
			short = name[:i]
		}
		// With control-flow integrity, a function called through a pointer
		// also names its entry in the jump table, which is smaller.
		if short != name && size >= sizes[short] {
			out[short], sizes[short] = addr, size
		}
	}
	if bytes.HasPrefix(data, []byte("MODULE ")) {
		// FUNC [m] address size parameter_size name
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 5 || fields[0] != "FUNC" {
				continue
			}
			if fields[1] == "m" {
				fields = fields[1:]
			}
			addr, err := strconv.ParseUint(fields[1], 16, 64)
			size, err2 := strconv.ParseUint(fields[2], 16, 64)
			if err == nil && err2 == nil {
				add(strings.Join(fields[4:], " "), addr, size)
			}
		}
		return out
	}
	d, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	syms, err := d.Symbols()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range syms {
		add(s.Name, s.Value, s.Size)
	}
	return out
}

// mangledLocal is the start of a file-local C++ function's mangled name,
// _ZL27aead_aes_gcm_openv_detachedPK15evp_aead_ctx_st...: its name's length.
var mangledLocal = regexp.MustCompile(`^_ZL(\d+)`)

// TestFreeblBinaries runs findFreebl on real freebl libraries:
//
//	SNOOPY_FREEBL_TEST=/usr/lib/x86_64-linux-gnu/libfreeblpriv3.so=libfreeblpriv3.debug go test -run FreeblBinaries ./internal/discover
//
// A file with symbols after "=" (for distribution builds, debuginfod has them)
// is checked against.
func TestFreeblBinaries(t *testing.T) {
	spec := os.Getenv("SNOOPY_FREEBL_TEST")
	if spec == "" {
		t.Skip("set SNOOPY_FREEBL_TEST to freebl libraries to check")
	}
	for _, item := range strings.Split(spec, ",") {
		path, debug, _ := strings.Cut(item, "=")
		t.Run(path, func(t *testing.T) {
			f, err := elf.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			got, err := findFreebl(f)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("AES_CreateContext %#x, AES_AEAD %#x", got["AES_CreateContext"], got["AES_AEAD"])
			if debug == "" {
				return
			}
			checked := 0
			for name, addr := range debugSymbols(t, debug) {
				if want, ok := got[name]; ok {
					off, err := fileOffset(f, addr)
					if err != nil || off != want {
						t.Errorf("%s at %#x, symbols say %#x", name, want, off)
					}
					checked++
				}
			}
			if checked != 2 {
				t.Errorf("symbols have %d of the 2 functions", checked)
			}
		})
	}
}

// A program that has BoringSSL's file name in it, but not BoringSSL's
// functions, is reported as a problem instead of being attached to.
func TestBoringSSLProblem(t *testing.T) {
	var cc string
	for _, name := range []string{"cc", "gcc", "clang"} {
		if p, err := exec.LookPath(name); err == nil {
			cc = p
			break
		}
	}
	if cc == "" || runtime.GOOS != "linux" {
		t.Skip("needs a C compiler on Linux")
	}
	dir := t.TempDir()
	src, bin := filepath.Join(dir, "x.c"), filepath.Join(dir, "x")
	code := `#include <stdio.h>
int main(void) { printf("%s %d\n", "third_party/boringssl/src/ssl/ssl_lib.cc", 0xd7); return 0; }
`
	if err := os.WriteFile(src, []byte(code), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(cc, "-O0", "-o", bin, src).CombinedOutput(); err != nil {
		t.Skipf("compile: %v: %s", err, out)
	}
	targets, err := Inspect(bin)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 1 || targets[0].Problem == nil || !strings.Contains(targets[0].Problem.Error(), "can't be traced") {
		t.Fatalf("got %+v", targets)
	}
	t.Log(targets[0].Problem)
}

func TestDescendants(t *testing.T) {
	proc := t.TempDir()
	for pid, stat := range map[int]string{
		1:  "1 (init) S 0 1 1",
		10: "10 (chrome) S 1 10 10",
		11: "11 (chrome (net) x) S 10 10 10", // a name with parentheses and a space
		12: "12 (cat) S 11 10 10",
		20: "20 (other) S 1 20 20",
	} {
		dir := filepath.Join(proc, strconv.Itoa(pid))
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(stat+" 0 -1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got := descendants(proc, 10)
	slices.Sort(got)
	if !slices.Equal(got, []int{10, 11, 12}) {
		t.Errorf("descendants of 10: %v", got)
	}
	if !isDescendant(proc, 12, 10) || isDescendant(proc, 20, 10) || isDescendant(proc, 10, 10) {
		t.Error("isDescendant is wrong")
	}
}

// A chrooted process's maps and exe name files by their path outside its
// root, which processFiles reaches them through.
func TestProcessFilesChroot(t *testing.T) {
	proc := t.TempDir()
	dir := filepath.Join(proc, "42")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	maps := "7f0000000000-7f0000001000 r-xp 00000000 08:01 123 /srv/fedora/usr/lib64/libssl.so.3\n"
	if err := os.WriteFile(filepath.Join(dir, "maps"), []byte(maps), 0o644); err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{"root": "/srv/fedora", "exe": "/srv/fedora/usr/bin/curl"} {
		if err := os.Symlink(target, filepath.Join(dir, link)); err != nil {
			t.Fatal(err)
		}
	}
	files, err := processFiles(proc, 42)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range files {
		got = append(got, f.path)
	}
	want := []string{filepath.Join(dir, "root/usr/lib64/libssl.so.3"), filepath.Join(dir, "root/usr/bin/curl")}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

// A process that has only just started hasn't loaded its libraries; Needed
// finds them as the loader will, here curl's libssl through libcurl.
func TestNeeded(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Skip("no curl")
	}
	proc := t.TempDir()
	dir := filepath.Join(proc, "7")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{"root": "/", "exe": curl} {
		if err := os.Symlink(target, filepath.Join(dir, link)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "environ"), []byte("HOME=/root\x00"), 0o644); err != nil {
		t.Fatal(err)
	}
	w := newWatcher(proc, false)
	var libs []string
	for _, target := range w.Needed(7) {
		libs = append(libs, filepath.Base(target.Path)+" "+target.Library.String())
	}
	if !slices.ContainsFunc(libs, func(l string) bool { return strings.HasPrefix(l, "libssl.so") && strings.HasSuffix(l, " openssl") }) {
		t.Errorf("libssl not among %q", libs)
	}
	if w.Known(7) {
		t.Error("its executable and root were never looked at, but Known says they were")
	}
}

// Per process, a file's targets are returned for every process that uses it,
// by its own path. Globally, suppress only targets with live probes.
func TestWatcherPerProcess(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Skip("no curl")
	}
	proc := t.TempDir()
	for _, pid := range []string{"7", "8"} {
		dir := filepath.Join(proc, pid)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for link, target := range map[string]string{"root": "/", "exe": curl} {
			if err := os.Symlink(target, filepath.Join(dir, link)); err != nil {
				t.Fatal(err)
			}
		}
	}
	paths := func(targets []Target) []string {
		var out []string
		for _, t := range targets {
			if t.Library == OpenSSL {
				out = append(out, t.Path)
			}
		}
		return out
	}
	for _, perProcess := range []bool{false, true} {
		w := newWatcher(proc, perProcess)
		active := false
		w.IsAttached = func(uint64, uint64, Library) bool { return active }
		first := paths(w.Needed(7))
		if retry := paths(w.Needed(7)); !slices.Equal(first, retry) {
			t.Fatal("failed attach suppressed retry")
		}
		active = true
		second := paths(w.Needed(8))
		active = false
		if retry := paths(w.Needed(7)); !slices.Equal(first, retry) {
			t.Fatal("detached target suppressed")
		}
		if len(first) == 0 {
			t.Fatal("no libssl found for curl")
		}
		if !perProcess && len(second) != 0 {
			t.Errorf("not per process, libssl was returned again: %q", second)
		}
		if perProcess && (len(second) != len(first) || !strings.HasPrefix(second[0], filepath.Join(proc, "8", "root"))) {
			t.Errorf("per process, the second process got %q, after %q", second, first)
		}
		if perProcess && w.Known(8) {
			t.Error("per process, Known says a process needs no probes of its own")
		}
	}
}

// In a container sharing the host's PID namespace, the host's libraries are
// found through /proc/1/root: the regular files, not their dev symlinks.
func TestHostLibraries(t *testing.T) {
	host := t.TempDir()
	dir := filepath.Join(host, "usr", "lib", "x86_64-linux-gnu")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "libssl.so.3"), []byte("elf"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("libssl.so.3", filepath.Join(dir, "libssl.so")); err != nil {
		t.Fatal(err)
	}
	proc := t.TempDir()
	if err := os.MkdirAll(filepath.Join(proc, "1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(host, filepath.Join(proc, "1", "root")); err != nil {
		t.Fatal(err)
	}
	got := hostLibraries(proc)
	want := []string{filepath.Join(proc, "1", "root", "usr", "lib", "x86_64-linux-gnu", "libssl.so.3")}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}

	// Our own root is the host's: nothing more.
	if err := os.Remove(filepath.Join(proc, "1", "root")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/", filepath.Join(proc, "1", "root")); err != nil {
		t.Fatal(err)
	}
	if got := hostLibraries(proc); len(got) != 0 {
		t.Errorf("with the same root, got %q", got)
	}
}

// --comm matches the program's file name too, for programs that rename
// themselves, as Node.js's official builds do.
func TestNameMatches(t *testing.T) {
	proc := t.TempDir()
	dir := filepath.Join(proc, "7")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "comm"), []byte("MainThread\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/opt/node-v24/bin/node", filepath.Join(dir, "exe")); err != nil {
		t.Fatal(err)
	}
	for prefix, want := range map[string]bool{"node": true, "no": true, "MainThread": true, "Main": true, "curl": false, "bin": false} {
		if got := nameMatches(proc, 7, prefix); got != want {
			t.Errorf("%q: %v", prefix, got)
		}
	}
	if nameMatches(proc, 8, "node") {
		t.Error("a process that isn't there matched")
	}
}

// An Erlang VM's program is beam.smp, in erts-<version>/bin.
func TestIsErlang(t *testing.T) {
	proc := t.TempDir()
	for pid, exe := range map[string]string{
		"1": "/usr/lib/erlang/erts-15.2/bin/beam.smp",
		"2": "/usr/local/lib/erlang/erts-16.0/bin/beam.smp (deleted)",
		"3": "/usr/bin/ruby3.4",
	} {
		if err := os.MkdirAll(filepath.Join(proc, pid), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(exe, filepath.Join(proc, pid, "exe")); err != nil {
			t.Fatal(err)
		}
	}
	for pid, want := range map[int]bool{1: true, 2: true, 3: false, 4: false} {
		if got := isErlang(proc, pid); got != want {
			t.Errorf("pid %d: %v", pid, got)
		}
	}
}

// definesFuncs tells a library that exports functions from one that only
// uses them, as an Erlang crypto NIF does unless libcrypto is linked in.
func TestDefinesFuncs(t *testing.T) {
	var crypto, ssl string
	for _, dir := range []string{"/usr/lib/x86_64-linux-gnu", "/usr/lib/aarch64-linux-gnu", "/usr/lib64", "/usr/lib"} {
		if found, _ := filepath.Glob(filepath.Join(dir, "libcrypto.so.3")); len(found) > 0 && crypto == "" {
			crypto = found[0]
		}
		if found, _ := filepath.Glob(filepath.Join(dir, "libssl.so.3")); len(found) > 0 && ssl == "" {
			ssl = found[0]
		}
	}
	if crypto == "" || ssl == "" {
		t.Skip("no OpenSSL 3 here")
	}
	if !definesFuncs(crypto, "EVP_EncryptUpdate", "EVP_DecryptUpdate") {
		t.Errorf("%s: doesn't define its EVP functions", crypto)
	}
	if definesFuncs(crypto, "EVP_EncryptUpdate", "no_such_function") {
		t.Errorf("%s: defines a function it hasn't", crypto)
	}
	if definesFuncs(ssl, "EVP_EncryptUpdate") { // libssl uses it
		t.Errorf("%s: an imported function taken for a defined one", ssl)
	}
}

func TestRustInfoDescribe(t *testing.T) {
	for _, c := range []struct {
		ri          RustInfo
		note, limit string
	}{
		{RustInfo{Seals: []uint64{1}, Opens: []uint64{2}, Tokio: true}, "records through aws-lc", ""},
		{RustInfo{RingSeals: []uint64{1}, RingOpens: []uint64{2}, Tokio: true}, "records through ring", ""},
		{RustInfo{Reads: []uint64{1}, Writes: []uint64{2}}, "", ""}, // synchronous, like ureq
		{RustInfo{Reads: []uint64{1}, Writes: []uint64{2}, Tokio: true}, "", "only its writes are traced"},
	} {
		note, limits := c.ri.describe()
		if note != c.note || !strings.Contains(limits, c.limit) || (c.limit == "") != (limits == "") {
			t.Errorf("%+v: %q, %q", c.ri, note, limits)
		}
	}
}

// Programs with QUICHE keep its error codes' names; the test binary has the
// one hasQUICStack looks for, as hasQUICStack's own literal, and sh hasn't.
func TestHasQUICStack(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]bool{self: true, "/bin/sh": false} {
		f, err := elf.Open(path)
		if err != nil {
			t.Skip(err)
		}
		if got := hasQUICStack(f); got != want {
			t.Errorf("%s: %v", path, got)
		}
		f.Close()
	}
}

func TestDeniedWarning(t *testing.T) {
	for _, tc := range []struct {
		denied []string
		root   bool
		want   string
	}{
		{[]string{"init[1]"}, true, "permission denied inspecting 1 process (init[1]); TLS libraries and Go programs only it uses are missed"},
		{[]string{"a[2]", "b[3]"}, false, "permission denied inspecting 2 processes (a[2], b[3]); TLS libraries and Go programs only they use are missed; run snoopy as root"},
		{[]string{"a[1]", "a[2]", "a[3]", "a[4]", "a[5]", "a[6]", "a[7]"}, true, "permission denied inspecting 7 processes (a[1], a[2], a[3], a[4], a[5] and 2 more); TLS libraries and Go programs only they use are missed"},
	} {
		if got := deniedWarning(tc.denied, tc.root).Error(); got != tc.want {
			t.Errorf("got  %q\nwant %q", got, tc.want)
		}
	}
}

func TestKnownNeedsLiveProbes(t *testing.T) {
	proc := t.TempDir()
	dir := filepath.Join(proc, "7")
	if err := os.MkdirAll(filepath.Join(dir, "root"), 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "exe")
	if err := os.WriteFile(path, []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	id, err := idOf(path)
	if err != nil {
		t.Fatal(err)
	}
	w := newWatcher(proc, false)
	w.ownRoot, err = dirID(filepath.Join(dir, "root"))
	if err != nil {
		t.Fatal(err)
	}
	w.seen.put(id, []Target{{Library: OpenSSL}})
	for _, live := range []bool{false, true, false} {
		w.IsAttached = func(dev, ino uint64, lib Library) bool {
			return live && dev == id.dev && ino == id.ino && lib == OpenSSL
		}
		if got := w.Known(7); got != live {
			t.Fatalf("Known = %v with live = %v", got, live)
		}
	}
}
