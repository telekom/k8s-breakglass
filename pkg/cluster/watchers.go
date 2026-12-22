package cluster

import (
	"context"
	"fmt"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	"go.uber.org/zap"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	clientcache "k8s.io/client-go/tools/cache"
	ctrl "sigs.k8s.io/controller-runtime"
)

// RegisterInvalidationHandlers wires controller-runtime cache event handlers to keep the ClientProvider caches fresh.
// It watches ClusterConfig and Secret events to invalidate cached ClusterConfigs and REST configs whenever
// a relevant object changes or is deleted. ClusterConfig callbacks receive both
// lookup keys, not the qualified names of other clusters sharing the bare name.
func RegisterInvalidationHandlers(ctx context.Context, mgr ctrl.Manager, provider *ClientProvider, log *zap.SugaredLogger, onClusterChange ...func(string)) error {
	if provider == nil {
		return fmt.Errorf("client provider is nil")
	}
	if mgr == nil {
		return fmt.Errorf("manager is nil")
	}
	cache := mgr.GetCache()
	if cache == nil {
		return fmt.Errorf("manager cache is nil")
	}

	ccInformer, err := cache.GetInformer(ctx, &breakglassv1alpha1.ClusterConfig{})
	if err != nil {
		return fmt.Errorf("get ClusterConfig informer: %w", err)
	}
	notify := func(cfg *breakglassv1alpha1.ClusterConfig) {
		for _, changed := range onClusterChange {
			changed(cfg.Name)
			changed(cacheKey(cfg.Namespace, cfg.Name))
		}
	}
	if _, err := ccInformer.AddEventHandler(clientcache.ResourceEventHandlerFuncs{
		AddFunc: func(obj interface{}) {
			cfg := extractClusterConfig(obj)
			if cfg == nil {
				return
			}
			// A new namesake invalidates a previously unique bare-name lookup,
			// not the original namespace's explicit client.
			provider.mu.Lock()
			if cached := provider.data[provider.byName[cfg.Name].key]; cached != nil && cached.Namespace != cfg.Namespace {
				provider.forgetBareNameLocked(cfg.Name)
			}
			provider.mu.Unlock()
			notify(cfg)
		},
		UpdateFunc: func(oldObj, newObj interface{}) {
			oldCfg := extractClusterConfig(oldObj)
			newCfg := extractClusterConfig(newObj)
			if newCfg == nil {
				return
			}
			if oldCfg != nil && oldCfg.ResourceVersion == newCfg.ResourceVersion {
				return
			}
			// A readiness write must refresh the object without resetting client
			// budgets or invalidating already queued requests.
			if oldCfg != nil && sameClientInputs(oldCfg, newCfg) {
				key := cacheKey(newCfg.Namespace, newCfg.Name)
				provider.mu.Lock()
				if cached := provider.data[key]; cached != nil && cached.ResourceVersion == oldCfg.ResourceVersion {
					provider.data[key] = newCfg.DeepCopy()
				}
				provider.mu.Unlock()
				return
			}
			provider.Invalidate(newCfg.Namespace, newCfg.Name)
			notify(newCfg)
			if log != nil {
				log.Debugw("ClusterConfig cache invalidated", "cluster", fmt.Sprintf("%s/%s", newCfg.Namespace, newCfg.Name))
			}
		},
		DeleteFunc: func(obj interface{}) {
			cfg := extractClusterConfig(obj)
			if cfg == nil {
				return
			}
			provider.Invalidate(cfg.Namespace, cfg.Name)
			notify(cfg)
			if log != nil {
				log.Debugw("ClusterConfig cache invalidated due to delete", "cluster", fmt.Sprintf("%s/%s", cfg.Namespace, cfg.Name))
			}
		},
	}); err != nil {
		return fmt.Errorf("register ClusterConfig invalidation handler: %w", err)
	}

	secretInformer, err := cache.GetInformer(ctx, &metav1.PartialObjectMetadata{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
	})
	if err != nil {
		return fmt.Errorf("get Secret informer: %w", err)
	}
	if _, err := secretInformer.AddEventHandler(secretInvalidationHandler(provider, log)); err != nil {
		return fmt.Errorf("register Secret invalidation handler: %w", err)
	}

	if log != nil {
		log.Infow("Registered ClusterConfig/Secret invalidation handlers")
	}
	return nil
}

func secretInvalidationHandler(provider *ClientProvider, log *zap.SugaredLogger) clientcache.ResourceEventHandlerFuncs {
	handler := clientcache.ResourceEventHandlerFuncs{
		UpdateFunc: func(oldObj, newObj interface{}) {
			oldSec := extractSecret(oldObj)
			sec := extractSecret(newObj)
			if sec == nil {
				return
			}
			if oldSec != nil && oldSec.ResourceVersion == sec.ResourceVersion {
				return
			}
			// Check kubeconfig secrets
			if provider.IsSecretTracked(sec.Namespace, sec.Name) {
				provider.InvalidateSecret(sec.Namespace, sec.Name)
				if log != nil {
					log.Debugw("ClusterConfig caches invalidated due to Secret update", "secret", fmt.Sprintf("%s/%s", sec.Namespace, sec.Name))
				}
			}
			// Check OIDC-related secrets (refresh tokens, client secrets, subject tokens, CAs)
			if provider.IsOIDCSecretTracked(sec.Namespace, sec.Name) {
				if provider.oidcProvider != nil && provider.oidcProvider.RotatedTokenWrite(sec.UID, sec.ResourceVersion) {
					// This replica wrote a replacement one-use refresh token. The
					// update changes only the rotated key and the generation it
					// refreshed is current, so keep it. External writes and Secret
					// replacements carry other versions and still invalidate.
					if log != nil {
						log.Debugw("Kept OIDC caches after controller-written rotated refresh token",
							"secret", fmt.Sprintf("%s/%s", sec.Namespace, sec.Name))
					}
				} else {
					provider.InvalidateOIDCSecrets(sec.Namespace, sec.Name)
					if log != nil {
						log.Debugw("ClusterConfig OIDC caches invalidated due to Secret update", "secret", fmt.Sprintf("%s/%s", sec.Namespace, sec.Name))
					}
				}
			}
		},
		DeleteFunc: func(obj interface{}) {
			sec := extractSecret(obj)
			if sec == nil {
				return
			}
			// Check kubeconfig secrets
			if provider.IsSecretTracked(sec.Namespace, sec.Name) {
				provider.InvalidateSecret(sec.Namespace, sec.Name)
				if log != nil {
					log.Debugw("ClusterConfig caches invalidated due to Secret delete", "secret", fmt.Sprintf("%s/%s", sec.Namespace, sec.Name))
				}
			}
			// Check OIDC-related secrets
			if provider.IsOIDCSecretTracked(sec.Namespace, sec.Name) {
				provider.InvalidateOIDCSecrets(sec.Namespace, sec.Name)
				if log != nil {
					log.Debugw("ClusterConfig OIDC caches invalidated due to Secret delete", "secret", fmt.Sprintf("%s/%s", sec.Namespace, sec.Name))
				}
			}
		},
	}
	// A live read can predate the informer's first observation after a relist.
	update := handler.UpdateFunc
	handler.AddFunc = func(obj any) { update(nil, obj) }
	return handler
}

func extractClusterConfig(obj interface{}) *breakglassv1alpha1.ClusterConfig {
	switch t := obj.(type) {
	case *breakglassv1alpha1.ClusterConfig:
		return t
	case clientcache.DeletedFinalStateUnknown:
		if cfg, ok := t.Obj.(*breakglassv1alpha1.ClusterConfig); ok {
			return cfg
		}
	}
	return nil
}

func extractSecret(obj interface{}) *metav1.PartialObjectMetadata {
	if tombstone, ok := obj.(clientcache.DeletedFinalStateUnknown); ok {
		obj = tombstone.Obj
	}
	secret, _ := obj.(*metav1.PartialObjectMetadata)
	return secret
}
