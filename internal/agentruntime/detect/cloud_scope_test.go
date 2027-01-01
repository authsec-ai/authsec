package detect

import (
	"testing"

	"github.com/authsec-ai/authsec/internal/agentruntime"
)

// A scope names an Azure or Google Cloud caller by the id the cloud states, and
// one operation of it; a name the caller chose matches nothing.
func TestCloudScopeMatches(t *testing.T) {
	const oid, sa = "0b9a6a3e-1111-4222-8333-444455556666", "ci@p-1.iam.gserviceaccount.com"
	const arn = "arn:aws:iam::111111111111:role/ci"
	const fed = "principal://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/gh/subject/repo:Org/app"
	az := agentruntime.Event{Provider: agentruntime.ProviderAzure, EventType: "AzureActivity", PrincipalType: "ServicePrincipal",
		PrincipalID: "0B9A6A3E-1111-4222-8333-444455556666", PrincipalARN: arn, EventName: "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE"}
	gc := agentruntime.Event{Provider: agentruntime.ProviderGCP, EventSource: "gcp:iam.googleapis.com", PrincipalType: "ServiceAccount",
		PrincipalID: sa, PrincipalARN: sa, EventName: "google.iam.admin.v1.SetIAMPolicy"}
	with := func(e agentruntime.Event, f func(*agentruntime.Event)) agentruntime.Event { f(&e); return e }
	public := with(gc, func(e *agentruntime.Event) {
		e.RequestFacts = map[string]string{agentruntime.FactAccessChange: agentruntime.AccessPublic}
	})
	aws := agentruntime.Event{PrincipalType: "IAMUser", PrincipalARN: "arn:aws:iam::111111111111:user/ci", PrincipalID: oid, EventName: "CreateUser"}
	for name, c := range map[string]struct {
		s    Scope
		e    agentruntime.Event
		want bool
	}{
		"azure caller":                       {Scope{PrincipalPattern: "azure:" + oid}, az, true},
		"azure caller and operation":         {Scope{PrincipalPattern: "azure:" + oid, Operation: azureRoleAssignment}, az, true},
		"another azure operation":            {Scope{PrincipalPattern: "azure:" + oid, Operation: "microsoft.authorization/roledefinitions/write"}, az, false},
		"another azure caller":               {Scope{PrincipalPattern: "azure:1b9a6a3e-1111-4222-8333-444455556666"}, az, false},
		"an app named like an ARN":           {Scope{PrincipalPattern: arn}, az, false},
		"an app with no stated id":           {Scope{PrincipalPattern: "azure:"}, with(az, func(e *agentruntime.Event) { e.PrincipalID = "" }), false},
		"google caller and operation":        {Scope{PrincipalPattern: "gcp:" + sa, Operation: "iam.googleapis.com:google.iam.admin.v1.setiampolicy"}, gc, true},
		"the same method in another service": {Scope{PrincipalPattern: "gcp:" + sa, Operation: "storage.googleapis.com:setiampolicy"}, gc, false},
		"a method of the same last name":     {Scope{PrincipalPattern: "gcp:" + sa, Operation: "iam.googleapis.com:setiampolicy"}, gc, false},
		"a grant to everyone":                {Scope{PrincipalPattern: "gcp:" + sa, Operation: "iam.googleapis.com:google.iam.admin.v1.setiampolicy"}, public, false},
		"a grant to everyone, any operation": {Scope{PrincipalPattern: "gcp:" + sa}, public, false},
		"a google scope on an azure event":   {Scope{PrincipalPattern: "gcp:" + oid}, az, false},
		"a federated caller":                 {Scope{PrincipalPattern: "gcp:" + fed}, with(gc, func(e *agentruntime.Event) { e.PrincipalID = fed }), true},
		"aws is unchanged":                   {Scope{PrincipalPattern: "arn:aws:iam::111111111111:user/*"}, aws, true},
		"an azure scope on an aws event":     {Scope{PrincipalPattern: "azure:" + oid}, aws, false},
	} {
		if got := c.s.Matches(c.e); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}
