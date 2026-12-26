package models

import "time"

// AWSTrailReading is what the last read of an account's CloudTrail trails
// showed about data events (cloud_connector attrs "trail_reading"), kept so
// that coverage says what is selected and when that was read. Names of buckets
// and resource types only: never an object key, a prefix or an event.
type AWSTrailReading struct {
	// ReadAt is the last read that returned anything; the facts below are its.
	ReadAt *time.Time `json:"read_at,omitempty"`
	// Regions were asked, RegionsFailed of them gave no answer.
	Regions       int `json:"regions"`
	RegionsFailed int `json:"regions_failed"`
	// Logging trails cover the account. Unread: trails whose status or
	// selectors gave no answer.
	Logging int `json:"logging"`
	Unread  int `json:"unread"`
	// S3 are the object calls the logging trails record; S3More how many
	// selections were left out here.
	S3     []AWSS3DataSelection `json:"s3,omitempty"`
	S3More int                  `json:"s3_more,omitempty"`
	// OtherTypes are the other resource types they record data events of.
	OtherTypes []string `json:"other_types,omitempty"`

	// FailedAt is set while the newest read returned nothing; Denied when AWS
	// refused it.
	FailedAt *time.Time `json:"failed_at,omitempty"`
	Denied   bool       `json:"denied,omitempty"`
}

// AWSS3DataSelection is one selection of S3 object calls.
type AWSS3DataSelection struct {
	Read  bool `json:"read"`
	Write bool `json:"write"`
	// Region: only that region's calls (a single-region trail); "" is every
	// region.
	Region string `json:"region,omitempty"`
	All    bool   `json:"all"`
	// Buckets are the first of BucketCount selected.
	Buckets     []string `json:"buckets,omitempty"`
	BucketCount int      `json:"bucket_count,omitempty"`
	Narrowed    bool     `json:"narrowed,omitempty"`
}
