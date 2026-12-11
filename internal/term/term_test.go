package term

import "testing"

func TestSafe(t *testing.T) {
	for in, want := range map[string]string{
		"plain text, Ünïcode ok":    "plain text, Ünïcode ok",
		"red \x1b[31mX\x1b[0m":      `red \x1b[31mX\x1b[0m`,
		"line\r\nbreak\tand bell\a": `line\x0d\x0abreak\x09and bell\x07`,
		"csi \u009b2J":              `csi \x9b2J`,
		"bidi ‮gnp.exe‬":            `bidi \u{202e}gnp.exe\u{202c}`,
		"isolate ⁦x⁩ ‏":             `isolate \u{2066}x\u{2069} \u{200f}`,
		"bad utf8 \xff":             `bad utf8 �`,
	} {
		if got := Safe(in); got != want {
			t.Errorf("Safe(%q) = %q, want %q", in, got, want)
		}
	}
}
