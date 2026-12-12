package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	yaml "gopkg.in/yaml.v3"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// NativeDecodeError represents an input read/decode failure rather than a
// policy that decoded successfully but is outside the supported subset.
type NativeDecodeError struct {
	Document int
	Err      error
}

func (e NativeDecodeError) Error() string {
	if e.Document > 0 {
		return fmt.Sprintf("document %d: %v", e.Document, e.Err)
	}
	return e.Err.Error()
}

func (e NativeDecodeError) Unwrap() error { return e.Err }

// ExitCode lets the CLI map input syntax/read failures to status 2.
func (NativeDecodeError) ExitCode() int { return 2 }

// DecodeNativePolicies decodes multi-document YAML and expands
// NetworkPolicyList items. It performs strict structural decoding but leaves
// semantic subset validation to ValidateNativePolicies.
func DecodeNativePolicies(data []byte) ([]NativeNetworkPolicy, error) {
	if len(data) > MaxNativePolicyBytes {
		return nil, NativeDecodeError{Err: fmt.Errorf("policy input exceeds %d bytes", MaxNativePolicyBytes)}
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var policies []NativeNetworkPolicy
	document := 0

	for {
		var node yaml.Node
		if err := decoder.Decode(&node); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, NativeDecodeError{Document: document + 1, Err: err}
		}

		document++
		if nativeEmptyDocument(&node) {
			continue
		}
		root := node.Content[0]
		if root.Kind != yaml.MappingNode {
			return nil, NativeValidationError{
				Document: document,
				Field:    "document",
				Message:  "must be a Kubernetes object",
			}
		}

		kind := mappingString(root, "kind")
		list := kind == NativeNetworkPolicyListKind
		if !list && kind != NativeNetworkPolicyKind {
			return nil, nativeShapeError(document, "kind", "must be NetworkPolicy or NetworkPolicyList")
		}
		if err := validateNativeFieldNames(root, "", document, list); err != nil {
			return nil, withNativeNodeContext(err, root, document)
		}
		items := []*yaml.Node{root}
		if list {
			if mappingString(root, "apiVersion") != NativeNetworkPolicyAPIVersion {
				return nil, nativeShapeError(document, "apiVersion", "must be networking.k8s.io/v1")
			}
			values := mappingValue(root, "items")
			if values == nil {
				return nil, nativeShapeError(document, "items", "must be provided for NetworkPolicyList")
			}
			items = values.Content
		}
		for i, item := range items {
			prefix := ""
			if list {
				prefix = fmt.Sprintf("items[%d].", i)
			}
			input, err := decodePolicy(item, document, prefix)
			if err != nil {
				return nil, err
			}
			policies = append(policies, input)
		}
	}

	return policies, nil
}

func nativeEmptyDocument(node *yaml.Node) bool {
	if node == nil || len(node.Content) == 0 {
		return true
	}
	root := node.Content[0]
	return nativeNullNode(root) && root.Value == ""
}

func nativeString(node *yaml.Node) bool {
	return node.Kind == yaml.ScalarNode && node.Tag == "!!str"
}

func mappingValue(root *yaml.Node, key string) *yaml.Node {
	if root != nil && root.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(root.Content); i += 2 {
			if nativeString(root.Content[i]) && root.Content[i].Value == key && !nativeNullNode(root.Content[i+1]) {
				return root.Content[i+1]
			}
		}
	}
	return nil
}

func mappingString(root *yaml.Node, key string) string {
	if value := mappingValue(root, key); value != nil && nativeString(value) {
		return value.Value
	}
	return ""
}

// stringMapNativeField has already checked every key and value.
func metadataStrings(metadata *yaml.Node, key string) map[string]string {
	node := mappingValue(metadata, key)
	if node == nil {
		return nil
	}
	values := make(map[string]string, len(node.Content)/2)
	for i := 0; i < len(node.Content); i += 2 {
		values[node.Content[i].Value] = node.Content[i+1].Value
	}
	return values
}

// Check presence before decoding value fields. Only the checked spec crosses
// the JSON boundary, so exported server metadata stays outside the compiler.
func decodePolicy(item *yaml.Node, document int, prefix string) (NativeNetworkPolicy, error) {
	metadata := mappingValue(item, "metadata")
	name, namespace := mappingString(metadata, "name"), mappingString(metadata, "namespace")
	invalid := func(field, message string) (NativeNetworkPolicy, error) {
		e := nativeShapeError(document, prefix+field, message)
		e.Name, e.Namespace = name, namespace
		return NativeNetworkPolicy{}, e
	}
	kind, version := mappingString(item, "kind"), mappingString(item, "apiVersion")
	if prefix != "" {
		if kind == "" {
			kind = NativeNetworkPolicyKind
		}
		if version == "" {
			version = NativeNetworkPolicyAPIVersion
		}
	}
	if version != NativeNetworkPolicyAPIVersion {
		return invalid("apiVersion", "must be networking.k8s.io/v1")
	}
	if kind != NativeNetworkPolicyKind {
		return invalid("kind", "must be NetworkPolicy")
	}
	if metadata == nil {
		return invalid("metadata", "must be provided")
	}
	spec := mappingValue(item, "spec")
	if spec == nil {
		return invalid("spec", "must be provided")
	}
	if mappingValue(spec, "podSelector") == nil {
		return invalid("spec.podSelector", "must be provided")
	}
	obj := &networkingv1.NetworkPolicy{
		TypeMeta: metav1.TypeMeta{Kind: kind, APIVersion: version},
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: namespace,
			Labels:      metadataStrings(metadata, "labels"),
			Annotations: metadataStrings(metadata, "annotations"),
		},
	}
	fields, err := checkedSpecValue(spec)
	if err != nil {
		return invalid("spec", err.Error())
	}
	data, err := json.Marshal(fields)
	if err != nil {
		return invalid("spec", err.Error())
	}
	if err = json.Unmarshal(data, &obj.Spec); err != nil {
		return invalid("spec", err.Error())
	}
	return NativeNetworkPolicy{NetworkPolicy: obj, SourceDocument: document, FieldPrefix: prefix}, nil
}

// The checked spec contains only objects, lists, strings, nulls and integer
// ports. Preserve quoted port names and let YAML resolve integer spellings.
func checkedSpecValue(node *yaml.Node) (any, error) {
	switch node.Kind {
	case yaml.MappingNode:
		fields := make(map[string]any, len(node.Content)/2)
		for i := 0; i < len(node.Content); i += 2 {
			value, err := checkedSpecValue(node.Content[i+1])
			if err != nil {
				return nil, err
			}
			fields[node.Content[i].Value] = value
		}
		return fields, nil
	case yaml.SequenceNode:
		items := make([]any, len(node.Content))
		for i, child := range node.Content {
			value, err := checkedSpecValue(child)
			if err != nil {
				return nil, err
			}
			items[i] = value
		}
		return items, nil
	default:
		if nativeString(node) {
			return node.Value, nil
		}
		var value any
		err := node.Decode(&value)
		return value, err
	}
}

type nativeFieldCheck func(node *yaml.Node, field string, document int) error

func validateNativeFieldNames(node *yaml.Node, field string, document int, list bool) error {
	if list {
		return validateNativeMapping(node, field, document, nativeListFields)
	}
	return validateNativeMapping(node, field, document, nativePolicyFields)
}

// Both schemas are read-only and shared across documents and list items.
var nativeListFields = map[string]nativeFieldCheck{
	"apiVersion": stringNativeField,
	"kind":       stringNativeField,
	"metadata":   mappingNativeField(nativeListMetadataFields),
	"items":      sequenceNativeField(requiredMappingNativeField(nativePolicyFields)),
}

var nativePolicyFields = map[string]nativeFieldCheck{
	"apiVersion": stringNativeField,
	"kind":       stringNativeField,
	"metadata":   mappingNativeField(nativeMetadataFields),
	"spec": mappingNativeField(map[string]nativeFieldCheck{
		"podSelector": mappingNativeField(nativeSelectorFields),
		"policyTypes": sequenceNativeField(stringNativeField),
		"ingress": sequenceNativeField(requiredMappingNativeField(map[string]nativeFieldCheck{
			"from":  sequenceNativeField(nativePeerFieldCheck),
			"ports": sequenceNativeField(nativePortFieldCheck),
		})),
		"egress": sequenceNativeField(requiredMappingNativeField(map[string]nativeFieldCheck{
			"to":    sequenceNativeField(nativePeerFieldCheck),
			"ports": sequenceNativeField(nativePortFieldCheck),
		})),
	}),
}

var nativeMetadataFields = map[string]nativeFieldCheck{
	"name":                       optionalStringNativeField,
	"generateName":               optionalStringNativeField,
	"namespace":                  optionalStringNativeField,
	"selfLink":                   optionalStringNativeField,
	"uid":                        optionalStringNativeField,
	"resourceVersion":            optionalStringNativeField,
	"generation":                 optionalIntegerNativeField,
	"creationTimestamp":          timestampNativeField,
	"deletionTimestamp":          timestampNativeField,
	"deletionGracePeriodSeconds": optionalIntegerNativeField,
	"labels":                     stringMapNativeField,
	"annotations":                stringMapNativeField,
	"ownerReferences": sequenceNativeField(requiredMappingNativeField(map[string]nativeFieldCheck{
		"apiVersion":         stringNativeField,
		"kind":               stringNativeField,
		"name":               stringNativeField,
		"uid":                stringNativeField,
		"controller":         optionalBooleanNativeField,
		"blockOwnerDeletion": optionalBooleanNativeField,
	})),
	"finalizers": sequenceNativeField(stringNativeField),
	"managedFields": sequenceNativeField(requiredMappingNativeField(map[string]nativeFieldCheck{
		"manager":     optionalStringNativeField,
		"operation":   optionalStringNativeField,
		"apiVersion":  optionalStringNativeField,
		"time":        timestampNativeField,
		"fieldsType":  optionalStringNativeField,
		"fieldsV1":    mapNativeField,
		"subresource": optionalStringNativeField,
	})),
}

var nativeListMetadataFields = map[string]nativeFieldCheck{
	"selfLink":           optionalStringNativeField,
	"resourceVersion":    optionalStringNativeField,
	"continue":           optionalStringNativeField,
	"remainingItemCount": optionalIntegerNativeField,
	"shardInfo": mappingNativeField(map[string]nativeFieldCheck{
		"selector": stringNativeField,
	}),
}

var nativeSelectorFields = map[string]nativeFieldCheck{
	"matchLabels": stringMapNativeField,
	"matchExpressions": sequenceNativeField(requiredMappingNativeField(map[string]nativeFieldCheck{
		"key":      stringNativeField,
		"operator": stringNativeField,
		"values":   sequenceNativeField(stringNativeField),
	})),
}

var nativePeerFieldCheck = requiredMappingNativeField(map[string]nativeFieldCheck{
	"podSelector":       mappingNativeField(nativeSelectorFields),
	"namespaceSelector": mappingNativeField(nativeSelectorFields),
	"ipBlock": mappingNativeField(map[string]nativeFieldCheck{
		"cidr":   stringNativeField,
		"except": sequenceNativeField(stringNativeField),
	}),
})

var nativePortFieldCheck = requiredMappingNativeField(map[string]nativeFieldCheck{
	"protocol": optionalStringNativeField,
	"port":     portValueNativeField,
	"endPort":  endPortField,
})

func validateNativeMapping(node *yaml.Node, field string, document int, checks map[string]nativeFieldCheck) error {
	if node.Kind != yaml.MappingNode {
		return nativeShapeError(document, field, "must be an object")
	}
	seen := make(map[string]struct{}, min(len(checks), len(node.Content)/2))
	for i := 0; i+1 < len(node.Content); i += 2 {
		keyNode := node.Content[i]
		valueNode := node.Content[i+1]
		if !nativeString(keyNode) {
			return nativeShapeError(document, field, "field names must be strings")
		}
		key := keyNode.Value
		childField := key
		if field != "" {
			childField = field + "." + key
		}
		if _, exists := seen[key]; exists {
			return nativeShapeError(document, childField, "duplicate field")
		}
		seen[key] = struct{}{}
		check, ok := checks[key]
		if !ok {
			return nativeShapeError(document, childField, "unknown field")
		}
		if check != nil {
			if err := check(valueNode, childField, document); err != nil {
				return err
			}
		}
	}
	return nil
}

func stringNativeField(node *yaml.Node, field string, document int) error {
	if !nativeString(node) {
		return nativeShapeError(document, field, "must be a string")
	}
	return nil
}

func optionalStringNativeField(node *yaml.Node, field string, document int) error {
	if nativeNullNode(node) {
		return nil
	}
	return stringNativeField(node, field, document)
}

func optionalIntegerNativeField(node *yaml.Node, field string, document int) error {
	if nativeNullNode(node) {
		return nil
	}
	if node.Kind != yaml.ScalarNode || node.Tag != "!!int" {
		return nativeShapeError(document, field, "must be an integer")
	}
	return nil
}

func optionalBooleanNativeField(node *yaml.Node, field string, document int) error {
	if nativeNullNode(node) {
		return nil
	}
	if node.Kind != yaml.ScalarNode || node.Tag != "!!bool" {
		return nativeShapeError(document, field, "must be a boolean")
	}
	return nil
}

func timestampNativeField(node *yaml.Node, field string, document int) error {
	if nativeNullNode(node) {
		return nil
	}
	if node.Kind != yaml.ScalarNode || (node.Tag != "!!str" && node.Tag != "!!timestamp") {
		return nativeShapeError(document, field, "must be an RFC 3339 timestamp")
	}
	return nil
}

// Kubernetes stores both endpoints as int32. Reject representation overflow
// here to preserve the exact source field. The shared validator checks 1..65535.
func endPortField(node *yaml.Node, field string, document int) error {
	if err := optionalIntegerNativeField(node, field, document); err != nil {
		return err
	}
	var value int32
	if err := node.Decode(&value); err != nil {
		return nativeShapeError(document, field, "must be a 32-bit integer")
	}
	return nil
}

func portValueNativeField(node *yaml.Node, field string, document int) error {
	if node.Tag == "!!int" {
		return endPortField(node, field, document)
	}
	if node.Kind != yaml.ScalarNode || (node.Tag != "!!str" && !nativeNullNode(node)) {
		return nativeShapeError(document, field, "must be an integer or string")
	}
	return nil
}

func mapNativeField(node *yaml.Node, field string, document int) error {
	if node.Kind != yaml.MappingNode && !nativeNullNode(node) {
		return nativeShapeError(document, field, "must be an object")
	}
	return nil
}

func stringMapNativeField(node *yaml.Node, field string, document int) error {
	if nativeNullNode(node) {
		return nil
	}
	if node.Kind != yaml.MappingNode {
		return nativeShapeError(document, field, "must be an object")
	}
	seen := make(map[string]struct{}, len(node.Content)/2)
	for i := 0; i+1 < len(node.Content); i += 2 {
		key := node.Content[i]
		value := node.Content[i+1]
		if !nativeString(key) {
			return nativeShapeError(document, field, "keys must be strings")
		}
		childField := field + "." + key.Value
		if _, exists := seen[key.Value]; exists {
			return nativeShapeError(document, childField, "duplicate field")
		}
		seen[key.Value] = struct{}{}
		if !nativeString(value) {
			return nativeShapeError(document, childField, "must be a string")
		}
	}
	return nil
}

func requiredMappingNativeField(checks map[string]nativeFieldCheck) nativeFieldCheck {
	return func(node *yaml.Node, field string, document int) error {
		return validateNativeMapping(node, field, document, checks)
	}
}

func mappingNativeField(checks map[string]nativeFieldCheck) nativeFieldCheck {
	return func(node *yaml.Node, field string, document int) error {
		if nativeNullNode(node) {
			return nil
		}
		return validateNativeMapping(node, field, document, checks)
	}
}

func sequenceNativeField(itemCheck nativeFieldCheck) nativeFieldCheck {
	return func(node *yaml.Node, field string, document int) error {
		if nativeNullNode(node) {
			return nil
		}
		if node.Kind != yaml.SequenceNode {
			return nativeShapeError(document, field, "must be a list")
		}
		for i, item := range node.Content {
			if itemCheck != nil {
				if err := itemCheck(item, fmt.Sprintf("%s[%d]", field, i), document); err != nil {
					return err
				}
			}
		}
		return nil
	}
}

func nativeNullNode(node *yaml.Node) bool {
	return node.Kind == yaml.ScalarNode && node.Tag == "!!null"
}

func nativeShapeError(document int, field, message string) NativeValidationError {
	return NativeValidationError{Document: document, Field: field, Message: message}
}

func withNativeNodeContext(err error, root *yaml.Node, document int) error {
	var validationErr NativeValidationError
	if !errors.As(err, &validationErr) {
		return err
	}
	validationErr.Document = document
	contextRoot := nativePolicyContextRoot(root, validationErr.Field)
	metadata := mappingValue(contextRoot, "metadata")
	validationErr.Namespace = mappingString(metadata, "namespace")
	validationErr.Name = mappingString(metadata, "name")
	return validationErr
}

func nativePolicyContextRoot(root *yaml.Node, field string) *yaml.Node {
	if root == nil || !strings.HasPrefix(field, "items[") {
		return root
	}
	end := strings.IndexByte(field, ']')
	if end < len("items[") {
		return root
	}
	index, err := strconv.Atoi(field[len("items["):end])
	if err != nil || index < 0 || root.Kind != yaml.MappingNode {
		return root
	}
	items := mappingValue(root, "items")
	if items != nil && items.Kind == yaml.SequenceNode && index < len(items.Content) {
		return items.Content[index]
	}
	return root
}

// LoadNativePoliciesFromBytes decodes and validates every native policy in a
// byte slice. It requires at least one NetworkPolicy object.
func LoadNativePoliciesFromBytes(data []byte) ([]NativeNetworkPolicy, error) {
	policies, err := DecodeNativePolicies(data)
	if err != nil {
		return nil, err
	}
	if len(policies) == 0 {
		return nil, NativeValidationError{Document: 1, Field: "document", Message: "contains no NetworkPolicy objects"}
	}
	if err := ValidateNativePolicies(policies); err != nil {
		return nil, err
	}
	return policies, nil
}
