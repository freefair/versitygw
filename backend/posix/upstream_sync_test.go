// Copyright 2026 Versity Software
// This file is licensed under the Apache License, Version 2.0.

package posix

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/versity/versitygw/internal/encryption"
	"github.com/versity/versitygw/internal/lifecycle"
	"github.com/versity/versitygw/s3response"
)

func TestPublishAndLifecycleMutationUseSameLock(t *testing.T) {
	p := newLifecycleTestBackend(t, "")
	createLifecycleTestBucket(t, p, "")
	release, err := p.lockObjectPublish(context.Background(), "bucket", "object")
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	unexpectedRelease, err := p.acquireObjectMutationLock(ctx, "bucket", "object")
	if unexpectedRelease != nil {
		unexpectedRelease()
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Lifecycle mutation bypassed the publish lock: %v", err)
	}
}

func TestAbsolutePathsEncryptionLifecycleAndMaintenance(t *testing.T) {
	t.Chdir(t.TempDir())
	p, _, _ := newArchiveTestBackendWithOptions(t, func(opts *PosixOpts) { opts.AbsolutePaths = true })
	ctx := context.Background()
	bucket, key := "bucket", "encrypted-object"
	if err := os.Mkdir(p.BucketPath(bucket), 0755); err != nil {
		t.Fatal(err)
	}
	payload := []byte("encrypted archive outside the working directory")
	if _, err := p.PutObject(ctx, s3response.PutObjectInput{
		Bucket: &bucket, Key: &key, Body: bytes.NewReader(payload), ContentLength: int64Ptr(int64(len(payload))),
		Encryption: &encryption.Intent{Mode: encryption.ModeSSES3},
	}); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(p.ObjectPath(bucket, key), old, old); err != nil {
		t.Fatal(err)
	}
	days := int32(0)
	config := lifecycle.Configuration{TransitionDefaultMinimumObjectSize: lifecycle.TransitionMinimumVariesByStorageClass, Rules: []lifecycle.Rule{{
		Filter: &lifecycle.Filter{}, Status: "Enabled", Transitions: []lifecycle.Transition{{Days: &days, StorageClass: "GLACIER"}},
	}}}
	if err := p.PutLifecycleConfiguration(ctx, bucket, config); err != nil {
		t.Fatal(err)
	}
	coordinator := lifecycle.Coordinator{Store: p, Executor: p, Clock: fixedLifecycleClock{time.Now()}}
	if err := coordinator.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	manifest, err := p.loadArchiveManifest(bucket, key)
	if err != nil || manifest == nil {
		t.Fatalf("archive manifest: %v, %v", manifest, err)
	}
	audit, err := p.AuditEncryption(ctx)
	if err != nil || audit.Objects != 1 {
		t.Fatalf("encryption inventory: %+v, %v", audit, err)
	}
	maintenance, err := p.RewrapEncryption(ctx, false)
	if err != nil || maintenance.Changed != 1 {
		t.Fatalf("rewrap: %+v, %v", maintenance, err)
	}
	buckets, err := p.ListLifecycleReconciliationBuckets(ctx)
	if err != nil || len(buckets) != 1 || buckets[0] != bucket {
		t.Fatalf("reconciliation buckets: %v, %v", buckets, err)
	}
	restoreDays := int32(1)
	if err := p.RestoreObject(ctx, &s3.RestoreObjectInput{Bucket: &bucket, Key: &key, RestoreRequest: &types.RestoreRequest{Days: &restoreDays}}); err != nil {
		t.Fatal(err)
	}
	result, err := p.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: &key})
	if err != nil {
		t.Fatal(err)
	}
	defer result.Body.Close()
	got, err := io.ReadAll(result.Body)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("restored body: %q, %v", got, err)
	}
	if _, err := os.Stat(bucket); !os.IsNotExist(err) {
		t.Fatalf("working directory contains a bucket: %v", err)
	}
}

func TestPutReportsPlaintextSizeAfterStaging(t *testing.T) {
	p := newLifecycleTestBackend(t, "")
	bucket, key := "bucket", "plain-object"
	if err := os.Mkdir(p.BucketPath(bucket), 0755); err != nil {
		t.Fatal(err)
	}
	payload := []byte("body")
	// Browser POST may advertise additional bytes after the form's final boundary.
	result, err := p.PutObject(context.Background(), s3response.PutObjectInput{
		Bucket: &bucket, Key: &key, Body: bytes.NewReader(payload), ContentLength: int64Ptr(20),
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Size == nil || *result.Size != int64(len(payload)) {
		t.Fatalf("reported size = %v, want %d", result.Size, len(payload))
	}
}
