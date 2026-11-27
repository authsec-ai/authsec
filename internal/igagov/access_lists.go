package igagov

// AccessActionLists hands the access-policy types' read, write and delete
// action lists to the action classifier (internal/awsactions, C3,
// SPEC-authsec-iga-backend.md §6.3: "reuse the internal/igagov/access_*.go
// lists"). They are BLOCK lists -- a read block also refuses ways to hand
// reading to someone else (lambda:AddPermission, kms:CreateGrant), so an
// action can be in more than one list. The classifier takes the highest
// class any of its sources gives an action, so a delegation action listed
// under read still classifies as permissions from the service reference.
//
// Copies: callers cannot change the lists the policy documents are built
// from.
func AccessActionLists() (read, write, del []string) {
	cat := func(lists ...[]string) []string {
		var out []string
		for _, l := range lists {
			out = append(out, l...)
		}
		return out
	}
	read = cat(bedrockModelRead, bedrockAgentRead, runtimeRead, dynamoRead, dynamoReadCopies, kmsRead,
		lambdaRead, smRead, sqsRead, sqsAllowRead, snsRead, ssmRead)
	write = cat(bedrockModelWrite, bedrockAgentWrite, runtimeWrite, dynamoWrite, kmsWrite, lambdaWrite,
		smWrite, sqsWrite, sqsAllowWrite, snsWrite, snsAllowWrite, ssmWrite)
	del = cat(bedrockAgentDelete, runtimeDelete, dynamoDelete, kmsDelete, lambdaDelete, smDelete, sqsDelete, snsDelete)
	return read, write, del
}
