package agent

type piAccount struct{ name string }

func piAccounts() []piAccount { return nil }

func piGatewayFiles(_ []piAccount, users, _ []string, _ string, _ []string) (map[string]string, map[string]string) {
	skipped := map[string]string{}
	for _, u := range users {
		skipped[u] = "not supported on this OS"
	}
	return map[string]string{}, skipped
}
