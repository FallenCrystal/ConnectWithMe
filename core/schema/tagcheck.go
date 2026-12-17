package schema

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/invopop/jsonschema"
)

var (
	snakeCaseTagRe = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	jsonSchemaType = reflect.TypeOf((*interface{ JSONSchema() *jsonschema.Schema })(nil)).Elem()
	leafTypes      = map[reflect.Type]bool{
		reflect.TypeOf(time.Time{}):       true,
		reflect.TypeOf(netip.Prefix{}):    true,
		reflect.TypeOf(netip.Addr{}):      true,
		reflect.TypeOf(netip.AddrPort{}):  true,
		reflect.TypeOf(json.RawMessage{}): true,
	}
)

// ValidateStructTags recursively validates that all exported fields of sample (a struct or
// pointer to struct) have snake_case json tags and jsonschema tags with a non-empty description=.
// Anonymous embedded structs without an explicit json field name are flattened.
func ValidateStructTags(sample any) error {
	if sample == nil {
		return errors.New("schema: nil sample passed to ValidateStructTags")
	}
	t := reflect.TypeOf(sample)
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct {
		return fmt.Errorf("schema: expected struct or pointer to struct, got %s", t.Kind())
	}
	visited := make(map[reflect.Type]bool)
	return validateStructType(t, "", visited)
}

func validateStructType(t reflect.Type, path string, visited map[reflect.Type]bool) error {
	if visited[t] {
		return nil
	}
	visited[t] = true

	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}

		fieldPath := f.Name
		if path != "" {
			fieldPath = path + "." + f.Name
		}

		jsonTag, hasJSON := f.Tag.Lookup("json")
		jsonName := ""
		if hasJSON {
			jsonName = strings.Split(jsonTag, ",")[0]
		}

		if f.Anonymous && jsonName == "" {
			ft := f.Type
			for ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct {
				if err := validateStructType(ft, path, visited); err != nil {
					return err
				}
				continue
			}
		}

		if !hasJSON || !snakeCaseTagRe.MatchString(jsonName) {
			return fmt.Errorf("schema: field %s (%s) must have a snake_case json tag matching ^[a-z][a-z0-9_]*$, got %q", fieldPath, t.String(), jsonTag)
		}

		jsTag, hasJS := f.Tag.Lookup("jsonschema")
		if !hasJS || !hasNonEmptyDescription(jsTag) {
			return fmt.Errorf("schema: field %s (%s) must have a jsonschema tag with non-empty description=", fieldPath, t.String())
		}

		if err := validateNestedType(f.Type, fieldPath, visited); err != nil {
			return err
		}
	}
	return nil
}

func hasNonEmptyDescription(jsTag string) bool {
	const prefix = "description="
	search := jsTag
	offset := 0
	for {
		idx := strings.Index(search, prefix)
		if idx == -1 {
			return false
		}
		absIdx := offset + idx
		if absIdx == 0 || jsTag[absIdx-1] == ',' {
			rest := jsTag[absIdx+len(prefix):]
			val := rest
			if comma := strings.IndexByte(rest, ','); comma != -1 {
				val = rest[:comma]
			}
			return strings.TrimSpace(val) != ""
		}
		offset = absIdx + len(prefix)
		search = jsTag[offset:]
	}
}

func isLeafType(t reflect.Type) bool {
	if leafTypes[t] {
		return true
	}
	if t.Implements(jsonSchemaType) || reflect.PointerTo(t).Implements(jsonSchemaType) {
		return true
	}
	return false
}

func validateNestedType(t reflect.Type, path string, visited map[reflect.Type]bool) error {
	for {
		switch t.Kind() {
		case reflect.Pointer, reflect.Slice, reflect.Array, reflect.Map:
			if isLeafType(t) {
				return nil
			}
			t = t.Elem()
		case reflect.Struct:
			if isLeafType(t) {
				return nil
			}
			return validateStructType(t, path, visited)
		default:
			return nil
		}
	}
}
