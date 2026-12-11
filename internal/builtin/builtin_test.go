package builtin

import (
	"reflect"
	"testing"

	"exitdial.com/checker/internal/plan"
)

func ids(p *plan.Plan) []string {
	var out []string
	for _, s := range p.Services {
		out = append(out, s.ID)
	}
	return out
}

func TestSelectPacks(t *testing.T) {
	p := &plan.Plan{Services: []plan.Service{{ID: "netflix"}, {ID: "api-openai", Pack: "ai-api"}, {ID: "x-other", Pack: "other"}}}
	q, miss := Select(p, "", "")
	if !reflect.DeepEqual(ids(q), []string{"netflix"}) || miss != nil {
		t.Fatalf("default run: %v %v", ids(q), miss)
	}
	q, _ = Select(p, "", "ai-api")
	if !reflect.DeepEqual(ids(q), []string{"netflix", "api-openai"}) {
		t.Fatalf("--pack ai-api: %v", ids(q))
	}
	q, _ = Select(p, "api-openai", "")
	if !reflect.DeepEqual(ids(q), []string{"api-openai"}) {
		t.Fatalf("--only a pack service: %v", ids(q))
	}
	if len(p.Services) != 3 {
		t.Fatal("Select changed the plan")
	}
	if got := Packs(p); !reflect.DeepEqual(got, []string{"ai-api", "other"}) {
		t.Fatalf("Packs: %v", got)
	}
	if got := CheckPacks(p, "ai-api, nope,"); !reflect.DeepEqual(got, []string{"nope"}) {
		t.Fatalf("CheckPacks: %v", got)
	}
}

func TestSelectAliases(t *testing.T) {
	p := &plan.Plan{Services: []plan.Service{{ID: "netflix"}, {ID: "anthropicapi"}, {ID: "geminiapi"}},
		Aliases: map[string]string{"api-anthropic": "anthropicapi", "api-gemini": "geminiapi"}}
	q, miss := Select(p, "api-anthropic, geminiapi,api-gemini", "")
	if !reflect.DeepEqual(ids(q), []string{"anthropicapi", "geminiapi"}) || len(miss) != 0 {
		t.Fatalf("aliases: %v %v", ids(q), miss)
	}
}
