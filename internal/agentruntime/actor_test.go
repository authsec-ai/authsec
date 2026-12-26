package agentruntime

import "testing"

// CloudTrail gives an anonymous caller and another account's principal the
// same type; only the account tells them apart.
func TestActorKindOf(t *testing.T) {
	const here, there = "111111111111", "222222222222"
	for _, c := range []struct{ typ, account, via, want string }{
		{"AWSAccount", "anonymous", "", ActorAnonymous},
		{"AWSAccount", "ANONYMOUS_PRINCIPAL", "", ActorAnonymous},
		{"Anonymous", "", "", ActorAnonymous},
		{"AWSAccount", there, "", ActorOtherAccount},
		{"AWSAccount", here, "", ActorThisAccount},
		{"AWSAccount", "", "", ActorUnknown},
		{"AWSAccount", "22222222222", "", ActorUnknown},
		{"AWSService", "", "cloudfront.amazonaws.com", ActorAWSService},
		{"", "", "events.amazonaws.com", ActorAWSService},
		{"AssumedRole", there, "", ActorRoleSession},
		{"Root", here, "", ActorRoot},
		{"", "", "", ActorUnknown},
		{"SomethingNew", there, "", ActorUnknown},
	} {
		if got := ActorKindOf(c.typ, c.account, c.via, here); got != c.want {
			t.Errorf("%q account %q via %q = %s, want %s", c.typ, c.account, c.via, got, c.want)
		}
	}
}
