// Package brand keeps every product-name string of the checker in one place.
package brand

const (
	// Name is the binary and tool name written to the result document.
	Name = "exitdial"
	// Homepage is the product's single public origin (pages, API, install, downloads).
	Homepage = "https://exitdial.com"
	// DefaultAPI is the API base; override it with the EXITDIAL_API env var
	// (for example http://127.0.0.1:8787 for a local `wrangler dev`).
	DefaultAPI = Homepage
	// APIEnv is the environment variable that overrides DefaultAPI.
	APIEnv = "EXITDIAL_API"
	// TokenEnv holds the agent token (agent mode).
	TokenEnv = "EXITDIAL_TOKEN"
	// KeyEnv holds an account key for one-off checks (an install key edk_… or an API token edp_…): with it the
	// service sends the full check plan, without it a sample.
	KeyEnv = "EXITDIAL_KEY"
	// LabelEnv names this exit for routing recommendations (agent mode; like --label).
	LabelEnv = "EXITDIAL_LABEL"
	// ProxyEnv is the exit proxy to measure through, like --proxy (check and agent): an environment file keeps the
	// proxy's password off the command line, where ps would show it.
	ProxyEnv = "EXITDIAL_PROXY"
	// RuleEnvPrefix is the only prefix custom checks may read with ${env:NAME}: the agent's token and settings
	// (and every other variable on the machine) stay out of reach of a rules file.
	RuleEnvPrefix = "EXITDIAL_RULE_"
	// NoLookupEnv set to 1 disables the RIPEstat ASN/organisation fallback.
	NoLookupEnv = "EXITDIAL_NO_LOOKUP"
	// NoStatsEnv set to 1 (or DO_NOT_TRACK=1, or --no-stats) leaves runs out of the service's daily statistics:
	// classify gets "X-Exitdial-Stats: off" and the service then adds nothing about the run to its daily sums.
	NoStatsEnv = "EXITDIAL_NO_STATS"
	// LabEnv set to 1 marks our own lab and test servers: the User-Agent says "lab" in every mode, so the cloud
	// counts none of their runs as a user's (cli_run skips lab), and install.sh marks its download the same way.
	LabEnv = "EXITDIAL_LAB"
	// StateDirEnv overrides where the cached check plan and the install key live (systemd's StateDirectory first,
	// else the user's cache directory).
	StateDirEnv = "EXITDIAL_STATE_DIR"
)
