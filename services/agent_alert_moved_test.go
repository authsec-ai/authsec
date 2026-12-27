package services

import "testing"

// AS-448: botocore writes its features in another order in each process. That
// is the same client; another feature, version or runtime is not.
func TestAgentAlertClientIgnoresTheOrderOfFeatures(t *testing.T) {
	const base = "Boto3/1.43.127 md/Botocore#1.43.127 exec-env/AWS_Lambda_python3.12 m/D,Z,b cfg/retry-mode#legacy"
	for ua, same := range map[string]bool{
		"Boto3/1.43.127 md/Botocore#1.43.127 exec-env/AWS_Lambda_python3.12 m/b,D,Z cfg/retry-mode#legacy": true,
		"Boto3/1.43.127 md/Botocore#1.43.127 exec-env/AWS_Lambda_python3.12 m/D,Z cfg/retry-mode#legacy":   false,
		"Boto3/1.43.128 md/Botocore#1.43.127 exec-env/AWS_Lambda_python3.12 m/D,Z,b cfg/retry-mode#legacy": false,
		"Boto3/1.43.127 md/Botocore#1.43.127 exec-env/AWS_Lambda_python3.13 m/D,Z,b cfg/retry-mode#legacy": false,
		"": false,
	} {
		if got := agentAlertClient(ua) == agentAlertClient(base); got != same {
			t.Errorf("same client %v, want %v: %q", got, same, ua)
		}
	}
}
