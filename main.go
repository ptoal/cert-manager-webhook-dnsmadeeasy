package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	extapi "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/klog/v2"

	"github.com/cert-manager/cert-manager/pkg/acme/webhook/apis/acme/v1alpha1"
	"github.com/cert-manager/cert-manager/pkg/acme/webhook/cmd"
)

const groupNameEnvVar = "GROUP_NAME"

func main() {
	groupName := os.Getenv(groupNameEnvVar)
	if groupName == "" {
		klog.Fatal("GROUP_NAME must be specified")
	}

	cmd.RunWebhookServer(groupName,
		&dnsMadeEasySolver{},
	)
}

// dnsMadeEasySolver implements the webhook.Solver interface for DNS Made Easy.
type dnsMadeEasySolver struct {
	client *kubernetes.Clientset
}

// solverConfig holds the configuration decoded from the solver's JSON config.
type solverConfig struct {
	APIKeySecretRef    secretKeyRef `json:"apiKeySecretRef"`
	SecretKeySecretRef secretKeyRef `json:"secretKeySecretRef"`
}

type secretKeyRef struct {
	Name string `json:"name"`
	Key  string `json:"key"`
}

func (s *dnsMadeEasySolver) Name() string {
	return "dnsmadeeasy"
}

func (s *dnsMadeEasySolver) Present(ch *v1alpha1.ChallengeRequest) error {
	cfg, err := loadConfig(ch.Config)
	if err != nil {
		return fmt.Errorf("failed to load config: %w", err)
	}

	dmeClient, err := s.newDMEClient(cfg, ch.ResourceNamespace)
	if err != nil {
		return fmt.Errorf("failed to create DME client: %w", err)
	}

	domain, record := splitDomain(ch.ResolvedFQDN)

	domainID, err := dmeClient.GetDomainID(domain)
	if err != nil {
		return fmt.Errorf("failed to get domain ID for %s: %w", domain, err)
	}

	return dmeClient.CreateTXTRecord(domainID, record, ch.Key)
}

func (s *dnsMadeEasySolver) CleanUp(ch *v1alpha1.ChallengeRequest) error {
	cfg, err := loadConfig(ch.Config)
	if err != nil {
		return fmt.Errorf("failed to load config: %w", err)
	}

	dmeClient, err := s.newDMEClient(cfg, ch.ResourceNamespace)
	if err != nil {
		return fmt.Errorf("failed to create DME client: %w", err)
	}

	domain, record := splitDomain(ch.ResolvedFQDN)

	domainID, err := dmeClient.GetDomainID(domain)
	if err != nil {
		return fmt.Errorf("failed to get domain ID for %s: %w", domain, err)
	}

	return dmeClient.DeleteTXTRecord(domainID, record, ch.Key)
}

func (s *dnsMadeEasySolver) Initialize(kubeClientConfig *rest.Config, _ <-chan struct{}) error {
	cl, err := kubernetes.NewForConfig(kubeClientConfig)
	if err != nil {
		return fmt.Errorf("failed to create kubernetes client: %w", err)
	}
	s.client = cl
	return nil
}

func (s *dnsMadeEasySolver) newDMEClient(cfg solverConfig, namespace string) (*DMEClient, error) {
	apiKey, err := s.getSecretValue(namespace, cfg.APIKeySecretRef.Name, cfg.APIKeySecretRef.Key)
	if err != nil {
		return nil, fmt.Errorf("failed to get API key: %w", err)
	}

	secretKey, err := s.getSecretValue(namespace, cfg.SecretKeySecretRef.Name, cfg.SecretKeySecretRef.Key)
	if err != nil {
		return nil, fmt.Errorf("failed to get secret key: %w", err)
	}

	return NewDMEClient(apiKey, secretKey), nil
}

func (s *dnsMadeEasySolver) getSecretValue(namespace, name, key string) (string, error) {
	secret, err := s.client.CoreV1().Secrets(namespace).Get(
		context.TODO(), name, metav1.GetOptions{},
	)
	if err != nil {
		return "", fmt.Errorf("failed to get secret %s/%s: %w", namespace, name, err)
	}

	data, ok := secret.Data[key]
	if !ok {
		return "", fmt.Errorf("key %q not found in secret %s/%s", key, namespace, name)
	}

	return string(data), nil
}

func loadConfig(cfgJSON *extapi.JSON) (solverConfig, error) {
	cfg := solverConfig{}
	if cfgJSON == nil {
		return cfg, nil
	}
	if err := json.Unmarshal(cfgJSON.Raw, &cfg); err != nil {
		return cfg, fmt.Errorf("error decoding solver config: %w", err)
	}
	return cfg, nil
}

// splitDomain splits a resolved FQDN like "_acme-challenge.apps.openshift.toal.ca."
// into the domain ("toal.ca") and the record name ("_acme-challenge.apps.openshift").
// It tries progressively shorter domain suffixes until DME recognizes one.
// For the initial implementation, it splits at the second-to-last dot.
func splitDomain(fqdn string) (string, string) {
	fqdn = strings.TrimSuffix(fqdn, ".")
	parts := strings.Split(fqdn, ".")

	if len(parts) < 3 {
		return fqdn, ""
	}

	// Domain is the last two parts (e.g., "toal.ca")
	domain := strings.Join(parts[len(parts)-2:], ".")
	record := strings.Join(parts[:len(parts)-2], ".")

	return domain, record
}
