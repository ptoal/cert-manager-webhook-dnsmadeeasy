package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"k8s.io/klog/v2"
)

const dmeBaseURL = "https://api.dnsmadeeasy.com/V2.0"

// DMEClient communicates with the DNS Made Easy REST API.
type DMEClient struct {
	apiKey    string
	secretKey string
	client    *http.Client
}

// dmeRecord represents a DNS record returned by the DME API.
type dmeRecord struct {
	ID    int    `json:"id"`
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
	TTL   int    `json:"ttl"`
}

// dmeDomain represents a managed domain returned by the DME API.
type dmeDomain struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
}

// dmeRecordResponse is the envelope for record list responses.
type dmeRecordResponse struct {
	Data       []dmeRecord `json:"data"`
	TotalPages int         `json:"totalPages"`
}

// NewDMEClient creates a new DNS Made Easy API client.
func NewDMEClient(apiKey, secretKey string) *DMEClient {
	return &DMEClient{
		apiKey:    apiKey,
		secretKey: secretKey,
		client:    &http.Client{Timeout: 30 * time.Second},
	}
}

// GetDomainID looks up the numeric domain ID for a domain name.
func (c *DMEClient) GetDomainID(domain string) (int, error) {
	resp, err := c.doRequest("GET", "/dns/managed/name?domainname="+domain, nil)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, fmt.Errorf("failed to read response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("DME API error (status %d): %s", resp.StatusCode, string(body))
	}

	var d dmeDomain
	if err := json.Unmarshal(body, &d); err != nil {
		return 0, fmt.Errorf("failed to decode domain response: %w", err)
	}

	return d.ID, nil
}

// CreateTXTRecord creates a TXT record under the given domain.
func (c *DMEClient) CreateTXTRecord(domainID int, name, value string) error {
	// Check if the exact record already exists (idempotent)
	existing, err := c.findTXTRecords(domainID, name)
	if err != nil {
		return err
	}
	for _, r := range existing {
		if strings.Trim(r.Value, "\"") == value {
			klog.Infof("TXT record %s already exists with value, skipping create", name)
			return nil
		}
	}

	payload := map[string]interface{}{
		"name":  name,
		"type":  "TXT",
		"value": value,
		"ttl":   300,
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("failed to marshal record: %w", err)
	}

	resp, err := c.doRequest("POST", fmt.Sprintf("/dns/managed/%d/records", domainID), body)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("DME API error creating record (status %d): %s", resp.StatusCode, string(respBody))
	}

	klog.Infof("Created TXT record %s in domain %d", name, domainID)
	return nil
}

// DeleteTXTRecord deletes a TXT record matching the name and value.
func (c *DMEClient) DeleteTXTRecord(domainID int, name, value string) error {
	records, err := c.findTXTRecords(domainID, name)
	if err != nil {
		return err
	}

	for _, r := range records {
		if strings.Trim(r.Value, "\"") == value {
			resp, err := c.doRequest("DELETE", fmt.Sprintf("/dns/managed/%d/records/%d", domainID, r.ID), nil)
			if err != nil {
				return err
			}
			resp.Body.Close()

			if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
				return fmt.Errorf("DME API error deleting record %d (status %d)", r.ID, resp.StatusCode)
			}

			klog.Infof("Deleted TXT record %s (ID %d) from domain %d", name, r.ID, domainID)
			return nil
		}
	}

	klog.Infof("TXT record %s with matching value not found, nothing to delete", name)
	return nil
}

// findTXTRecords returns all TXT records matching the given name.
func (c *DMEClient) findTXTRecords(domainID int, name string) ([]dmeRecord, error) {
	resp, err := c.doRequest("GET", fmt.Sprintf("/dns/managed/%d/records?type=TXT&recordName=%s", domainID, name), nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DME API error listing records (status %d): %s", resp.StatusCode, string(body))
	}

	var result dmeRecordResponse
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, fmt.Errorf("failed to decode records response: %w", err)
	}

	return result.Data, nil
}

// doRequest performs an authenticated HTTP request to the DME API.
func (c *DMEClient) doRequest(method, path string, body []byte) (*http.Response, error) {
	url := dmeBaseURL + path

	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}

	req, err := http.NewRequest(method, url, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	// DME API requires HMAC-SHA1 signature of the current timestamp
	now := time.Now().UTC().Format(time.RFC1123)
	mac := hmac.New(sha1.New, []byte(c.secretKey))
	mac.Write([]byte(now))
	signature := hex.EncodeToString(mac.Sum(nil))

	req.Header.Set("x-dnsme-apiKey", c.apiKey)
	req.Header.Set("x-dnsme-requestDate", now)
	req.Header.Set("x-dnsme-hmac", signature)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	return c.client.Do(req)
}
