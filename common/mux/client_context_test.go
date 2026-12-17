package mux_test

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/mux"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
)

type workerContext struct {
	instance *core.Instance
	err      error
	target   net.Destination
	extra    any
}

type extraKey struct{}

// contextRecorder is a proxy.Outbound that records the context of the
// worker connection and returns at once.
type contextRecorder struct {
	got chan workerContext
}

func (r *contextRecorder) Process(ctx context.Context, _ *transport.Link, _ internet.Dialer) error {
	wc := workerContext{
		instance: core.FromContext(ctx),
		err:      ctx.Err(),
		extra:    ctx.Value(extraKey{}),
	}
	if outbounds := session.OutboundsFromContext(ctx); len(outbounds) > 0 {
		wc.target = outbounds[len(outbounds)-1].Target
	}
	r.got <- wc
	return nil
}

func createWorker(t *testing.T, factory *mux.DialingWorkerFactory, rec *contextRecorder) workerContext {
	t.Helper()
	worker, err := factory.Create()
	if err != nil {
		t.Fatal(err)
	}
	select {
	case wc := <-rec.got:
		select {
		case <-worker.WaitClosed():
		case <-time.After(5 * time.Second):
			t.Error("worker is not closed after its connection ended")
		}
		return wc
	case <-time.After(5 * time.Second):
		t.Fatal("worker connection is not processed")
	}
	return workerContext{}
}

func TestDialingWorkerFactoryCarriesInstance(t *testing.T) {
	instance := new(core.Instance)
	ctx := context.WithValue(context.Background(), core.XrayKey(1), instance)
	ctx = context.WithValue(ctx, extraKey{}, "handler value")
	ctx, cancel := context.WithCancel(ctx)
	cancel() // the worker must not inherit cancellation of the handler context

	rec := &contextRecorder{got: make(chan workerContext, 1)}
	wc := createWorker(t, &mux.DialingWorkerFactory{Proxy: rec, Ctx: ctx}, rec)

	if wc.instance != instance {
		t.Error("worker connection does not carry the instance of its handler")
	}
	if wc.err != nil {
		t.Error("worker connection inherited cancellation: ", wc.err)
	}
	if wc.extra != nil {
		t.Error("worker connection inherited a handler context value: ", wc.extra)
	}
	if want := net.TCPDestination(net.DomainAddress("v1.mux.cool"), 9527); wc.target != want {
		t.Error("worker target: ", wc.target, ", want ", want)
	}
}

func TestDialingWorkerFactoryWithoutContext(t *testing.T) {
	for name, ctx := range map[string]context.Context{
		"nil":         nil,
		"no instance": context.Background(),
	} {
		t.Run(name, func(t *testing.T) {
			rec := &contextRecorder{got: make(chan workerContext, 1)}
			wc := createWorker(t, &mux.DialingWorkerFactory{Proxy: rec, Ctx: ctx}, rec)
			if wc.instance != nil {
				t.Error("unexpected instance in worker context")
			}
			if wc.err != nil {
				t.Error("worker context is done: ", wc.err)
			}
		})
	}
}
