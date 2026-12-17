// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package doublewrite

import (
	"context"
	"fmt"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cilium/hive/hivetest"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/rand"

	"github.com/cilium/cilium/pkg/allocator"
	"github.com/cilium/cilium/pkg/identity/key"
	"github.com/cilium/cilium/pkg/idpool"
	k8sClient "github.com/cilium/cilium/pkg/k8s/client/testutils"
	"github.com/cilium/cilium/pkg/k8s/identitybackend"
	kvstoreallocator "github.com/cilium/cilium/pkg/kvstore/allocator"
	"github.com/cilium/cilium/pkg/labels"

	"github.com/cilium/cilium/pkg/kvstore"
	"github.com/cilium/cilium/pkg/testutils"
)

func setup(tb testing.TB) (string, *k8sClient.FakeClientset, kvstore.BackendOperations, allocator.Backend) {
	tb.Helper()
	return setupWithReadMode(tb, true)
}

func setupWithReadMode(tb testing.TB, readFromKVStore bool) (string, *k8sClient.FakeClientset, kvstore.BackendOperations, allocator.Backend) {
	tb.Helper()

	testutils.IntegrationTest(tb)

	kvstoreClient := kvstore.SetupDummy(tb, "etcd")
	kvstorePrefix := fmt.Sprintf("test-prefix-%s", rand.String(12))
	kubeClient, _ := k8sClient.NewFakeClientset(hivetest.Logger(tb))
	backend, err := NewDoubleWriteBackend(
		hivetest.Logger(tb),
		DoubleWriteBackendConfiguration{
			CRDBackendConfiguration: identitybackend.CRDBackendConfiguration{
				Store:    nil,
				StoreSet: &atomic.Bool{},
				Client:   kubeClient,
				KeyFunc:  (&key.GlobalIdentity{}).PutKeyFromMap,
			},
			KVStoreBackendConfiguration: kvstoreallocator.KVStoreBackendConfiguration{
				BasePath: kvstorePrefix,
				Suffix:   "a",
				Typ:      &key.GlobalIdentity{},
				Backend:  kvstoreClient,
			},
			ReadFromKVStore: readFromKVStore,
		})
	require.NoError(tb, err)
	require.NotNil(tb, backend)

	return kvstorePrefix, kubeClient, kvstoreClient, backend
}

// fakeBackend embeds allocator.Backend so that only the methods exercised by a
// test need to be implemented; every other method is nil and must not be called.
type fakeBackend struct {
	allocator.Backend
	listAndWatch func(ctx context.Context, handler allocator.CacheMutations)
}

func (f *fakeBackend) ListAndWatch(ctx context.Context, handler allocator.CacheMutations) {
	f.listAndWatch(ctx, handler)
}

// countingHandler records how many times OnListDone is invoked on it.
type countingHandler struct {
	NoOpHandler
	onListDone atomic.Int32
}

func (h *countingHandler) OnListDone() { h.onListDone.Add(1) }

// TestListAndWatchReadFromKVStoreSingleOnListDone is a regression test for a
// double-close of the allocator's listDone channel. In read-from-KVStore mode
// the real handler must be driven only by the KVStore backend. Previously a
// missing return caused the CRD backend to also run with the real handler once
// the KVStore watch returned, delivering a second OnListDone/Sync event and
// panicking with "close of closed channel" in the identity watcher.
func TestListAndWatchReadFromKVStoreSingleOnListDone(t *testing.T) {
	handler := &countingHandler{}

	// The KVStore backend receives the real handler, signals sync completion,
	// then returns while the context is still live (mimicking a transient
	// etcd/watch disconnect rather than a shutdown).
	kvstoreBackend := &fakeBackend{listAndWatch: func(ctx context.Context, h allocator.CacheMutations) {
		h.OnListDone()
	}}
	// The CRD backend forwards OnListDone to whatever handler it is given, so a
	// duplicate only reaches the real handler if it is (incorrectly) wired to it.
	crdBackend := &fakeBackend{listAndWatch: func(ctx context.Context, h allocator.CacheMutations) {
		h.OnListDone()
	}}

	backend := &doubleWriteBackend{
		logger:          hivetest.Logger(t),
		crdBackend:      crdBackend,
		kvstoreBackend:  kvstoreBackend,
		readFromKVStore: true,
	}

	backend.ListAndWatch(context.Background(), handler)

	require.Equal(t, int32(1), handler.onListDone.Load(),
		"real handler must receive exactly one OnListDone in read-from-KVStore mode")
}

func TestAllocateID(t *testing.T) {
	kvstorePrefix, kubeClient, kvstoreClient, backend := setup(t)

	// Allocate a new identity
	lbls := labels.NewLabelsFromSortedList("id=foo")
	k := &key.GlobalIdentity{LabelArray: lbls.LabelArray()}
	identityID := idpool.ID(10)
	_, err := backend.AllocateID(context.Background(), identityID, k)
	require.NoError(t, err)

	// Verify that both the CRD and the KVStore identities have been created
	// 1. CRD
	ids, err := kubeClient.CiliumV2().CiliumIdentities().List(context.Background(), metav1.ListOptions{})
	require.NoError(t, err)
	require.Len(t, ids.Items, 1)
	require.Equal(t, identityID.String(), ids.Items[0].Name)
	require.Equal(t,
		k.GetAsMap(),
		ids.Items[0].SecurityLabels,
	)

	// 2. KVStore
	kvPairs, err := kvstoreClient.ListPrefix(context.Background(), kvstore.JoinKey(kvstorePrefix, "id"))
	require.NoError(t, err)
	require.Len(t, kvPairs, 1)
	require.Equal(t,
		k.GetKey(),
		string(kvPairs[fmt.Sprintf("%s/id/%s", kvstorePrefix, identityID)].Data),
	)
}

func TestAllocateIDFailure(t *testing.T) {
	kvstorePrefix, kubeClient, kvstoreClient, backend := setup(t)

	// Allocate a new identity
	lbls := labels.NewLabelsFromSortedList("id=foo")
	k := &key.GlobalIdentity{LabelArray: lbls.LabelArray()}
	identityID := idpool.ID(10)

	// Pre-create the identity in the KVStore so as to trigger failure during allocation
	_, err := kvstoreClient.CreateOnly(context.Background(), kvstore.JoinKey(kvstorePrefix, "id", strconv.FormatUint(uint64(identityID), 10)), []byte(k.GetKey()), false)
	require.NoError(t, err)

	_, err = backend.AllocateID(context.Background(), identityID, k)
	// The KVStore allocation should have failed
	require.ErrorContains(t, err, "unable to create master key")

	// Verify that the identity has not been created as a CRD
	ids, err := kubeClient.CiliumV2().CiliumIdentities().List(context.Background(), metav1.ListOptions{})
	require.NoError(t, err)
	require.Empty(t, ids.Items)
}

func TestGetID(t *testing.T) {
	kvstorePrefix, kubeClient, kvstoreClient, backend := setup(t)

	// Allocate a new identity
	lbls := labels.NewLabelsFromSortedList("id=foo")
	k := &key.GlobalIdentity{LabelArray: lbls.LabelArray()}
	identityID := idpool.ID(10)
	_, err := backend.AllocateID(context.Background(), identityID, k)
	require.NoError(t, err)

	// Get the identity. It will be retrieved from the KVStore ("ReadFromKVStore: true").
	returnedKey, err := backend.GetByID(context.Background(), identityID)
	require.NoError(t, err)
	require.Equal(t, returnedKey.GetKey(), k.GetKey())

	// Delete the CRD identity
	err = kubeClient.CiliumV2().CiliumIdentities().Delete(context.Background(), identityID.String(), metav1.DeleteOptions{})
	require.NoError(t, err)

	// Verify that the identity is still retrievable from the KVStore
	returnedKey, err = backend.GetByID(context.Background(), identityID)
	require.NoError(t, err)
	require.Equal(t, returnedKey.GetKey(), k.GetKey())

	// Delete the KVStore identity
	err = kvstoreClient.Delete(context.Background(), kvstore.JoinKey(kvstorePrefix, "id", identityID.String()))
	require.NoError(t, err)

	// Verify that we can't retrieve the identity anymore
	returnedKey, err = backend.GetByID(context.Background(), identityID)
	require.NoError(t, err)
	require.Nil(t, returnedKey)
}

func TestAcquireReferenceReadFromCRDRecreatesKVStoreMasterKey(t *testing.T) {
	kvstorePrefix, _, kvstoreClient, backend := setupWithReadMode(t, false)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go backend.ListAndWatch(ctx, NoOpHandler{})

	k := &key.GlobalIdentity{LabelArray: labels.NewLabelsFromSortedList("id=foo").LabelArray()}
	identityID := idpool.ID(10)
	_, err := backend.AllocateID(ctx, identityID, k)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		returnedKey, err := backend.GetByID(ctx, identityID)
		return err == nil && returnedKey != nil
	}, 10*time.Second, 50*time.Millisecond)

	masterKey := kvstore.JoinKey(kvstorePrefix, "id", identityID.String())
	require.NoError(t, kvstoreClient.Delete(ctx, masterKey))

	lock, err := backend.Lock(ctx, k)
	require.NoError(t, err)
	require.NoError(t, backend.AcquireReference(ctx, identityID, k, lock))
	require.NoError(t, lock.Unlock(context.Background()))

	master, err := kvstoreClient.Get(ctx, masterKey)
	require.NoError(t, err)
	require.Equal(t, k.GetKey(), string(master))

	value, err := kvstoreClient.Get(ctx, kvstore.JoinKey(kvstorePrefix, "value", k.GetKey(), "a"))
	require.NoError(t, err)
	require.Equal(t, identityID.String(), string(value))
}

func TestAcquireReferenceReadFromCRDKeepsExistingKVStoreMasterKey(t *testing.T) {
	kvstorePrefix, _, kvstoreClient, backend := setupWithReadMode(t, false)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go backend.ListAndWatch(ctx, NoOpHandler{})

	k := &key.GlobalIdentity{LabelArray: labels.NewLabelsFromSortedList("id=foo").LabelArray()}
	identityID := idpool.ID(10)
	_, err := backend.AllocateID(ctx, identityID, k)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		returnedKey, err := backend.GetByID(ctx, identityID)
		return err == nil && returnedKey != nil
	}, 10*time.Second, 50*time.Millisecond)

	masterKey := kvstore.JoinKey(kvstorePrefix, "id", identityID.String())
	require.NoError(t, kvstoreClient.Update(ctx, masterKey, []byte("id=bar;"), false))

	lock, err := backend.Lock(ctx, k)
	require.NoError(t, err)
	require.NoError(t, backend.AcquireReference(ctx, identityID, k, lock))
	require.NoError(t, lock.Unlock(context.Background()))

	master, err := kvstoreClient.Get(ctx, masterKey)
	require.NoError(t, err)
	require.Equal(t, "id=bar;", string(master))
}

func TestAllocateReadFromCRDReusedIdentityHasKVStoreMasterKey(t *testing.T) {
	kvstorePrefix, _, kvstoreClient, backend := setupWithReadMode(t, false)
	ctx := context.Background()

	a, err := allocator.NewAllocator(hivetest.Logger(t), &key.GlobalIdentity{}, backend,
		allocator.WithMin(1), allocator.WithMax(100), allocator.WithoutGC(), allocator.WithSyncInterval(time.Hour))
	require.NoError(t, err)
	t.Cleanup(a.Delete)
	require.NoError(t, a.WaitForInitialSync(ctx))

	k := &key.GlobalIdentity{LabelArray: labels.NewLabelsFromSortedList("id=foo").LabelArray()}
	identityID, isNew, _, err := a.Allocate(ctx, k)
	require.NoError(t, err)
	require.True(t, isNew)

	lastUse, err := a.Release(ctx, k)
	require.NoError(t, err)
	require.True(t, lastUse)

	masterKey := kvstore.JoinKey(kvstorePrefix, "id", identityID.String())
	require.NoError(t, kvstoreClient.Delete(ctx, masterKey))

	reusedID, isNew, _, err := a.Allocate(ctx, k)
	require.NoError(t, err)
	require.False(t, isNew)
	require.Equal(t, identityID, reusedID)

	master, err := kvstoreClient.Get(ctx, masterKey)
	require.NoError(t, err)
	require.Equal(t, k.GetKey(), string(master))
}

func TestAcquireReferenceReadFromCRDFailureSkipsKVStore(t *testing.T) {
	kvstorePrefix, _, kvstoreClient, backend := setupWithReadMode(t, false)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go backend.ListAndWatch(ctx, NoOpHandler{})

	// The identity doesn't exist as a CRD, so the CRD backend rejects the reference.
	k := &key.GlobalIdentity{LabelArray: labels.NewLabelsFromSortedList("id=foo").LabelArray()}
	identityID := idpool.ID(10)

	lock, err := backend.Lock(ctx, k)
	require.NoError(t, err)
	require.Error(t, backend.AcquireReference(ctx, identityID, k, lock))
	require.NoError(t, lock.Unlock(context.Background()))

	master, err := kvstoreClient.Get(ctx, kvstore.JoinKey(kvstorePrefix, "id", identityID.String()))
	require.NoError(t, err)
	require.Nil(t, master)

	value, err := kvstoreClient.Get(ctx, kvstore.JoinKey(kvstorePrefix, "value", k.GetKey(), "a"))
	require.NoError(t, err)
	require.Nil(t, value)
}
