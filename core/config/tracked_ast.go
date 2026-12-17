package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/tailscale/hujson"
)

type nodeKind uint8

const (
	kindNull nodeKind = iota
	kindBool
	kindNumber
	kindString
	kindObject
	kindArray
)

type trackedMember struct {
	Key       string
	KeyOrigin Origin
	Value     *trackedNode
}

type trackedNode struct {
	Kind    nodeKind
	Raw     []byte // standard JSON bytes for scalars
	Str     string // unescaped string when Kind == kindString
	Members []trackedMember
	Elems   []*trackedNode
	Origin  Origin
}

// mergeByIDArrays lists the 11 array keys merged by element "id" per 02 §4 Stage 2.
var mergeByIDArrays = map[string]bool{
	"networks":             true,
	"outbounds":            true,
	"packet_sockets":       true,
	"inbounds":             true,
	"decorators":           true,
	"upstreams":            true,
	"bootstrap_candidates": true,
	"discovery":            true,
	"services":             true,
	"codecs":               true,
	"dial_profiles":        true,
}

func parseTrackedJSONC(raw []byte, file string, fromExtends bool) (*trackedNode, error) {
	val, err := hujson.Parse(raw)
	if err != nil {
		line, col := parseHujsonErrorPos(err, raw)
		return nil, newSingleError(
			ErrJSONCSyntax,
			StageJSONCParse,
			Origin{File: file, Line: line, Column: col, FromExtends: fromExtends},
			"",
			err.Error(),
			err,
		)
	}
	return buildTrackedNode(val, raw, file, fromExtends), nil
}

func parseHujsonErrorPos(err error, raw []byte) (int, int) {
	msg := err.Error()
	// hujson formats errors as: "hujson: line %d, column %d: ..."
	const prefix = "hujson: line "
	if idx := strings.Index(msg, prefix); idx != -1 {
		rest := msg[idx+len(prefix):]
		if comma := strings.Index(rest, ", column "); comma != -1 {
			lineStr := rest[:comma]
			colRest := rest[comma+len(", column "):]
			if colon := strings.IndexByte(colRest, ':'); colon != -1 {
				colStr := colRest[:colon]
				l, err1 := strconv.Atoi(lineStr)
				c, err2 := strconv.Atoi(colStr)
				if err1 == nil && err2 == nil {
					return l, c
				}
			}
		}
	}
	if len(raw) == 0 {
		return 1, 1
	}
	return 1, 1
}

func offsetToLineCol(b []byte, offset int) (int, int) {
	if offset < 0 {
		offset = 0
	}
	if offset > len(b) {
		offset = len(b)
	}
	prefix := b[:offset]
	line := 1 + bytes.Count(prefix, []byte{'\n'})
	lastNL := bytes.LastIndexByte(prefix, '\n')
	lineStart := 0
	if lastNL >= 0 {
		lineStart = lastNL + 1
	}
	col := 1 + utf8.RuneCount(prefix[lineStart:])
	return line, col
}

func buildTrackedNode(v hujson.Value, raw []byte, file string, fromExtends bool) *trackedNode {
	line, col := offsetToLineCol(raw, v.StartOffset)
	orig := Origin{
		File:        file,
		Line:        line,
		Column:      col,
		FromExtends: fromExtends,
	}

	switch vt := v.Value.(type) {
	case *hujson.Object:
		members := make([]trackedMember, 0, len(vt.Members))
		for _, m := range vt.Members {
			kl, kc := offsetToLineCol(raw, m.Name.StartOffset)
			kStr := ""
			if lit, ok := m.Name.Value.(hujson.Literal); ok {
				kStr = lit.String()
			}
			members = append(members, trackedMember{
				Key: kStr,
				KeyOrigin: Origin{
					File:        file,
					Line:        kl,
					Column:      kc,
					FromExtends: fromExtends,
				},
				Value: buildTrackedNode(m.Value, raw, file, fromExtends),
			})
		}
		return &trackedNode{
			Kind:    kindObject,
			Members: members,
			Origin:  orig,
		}

	case *hujson.Array:
		elems := make([]*trackedNode, 0, len(vt.Elements))
		for _, el := range vt.Elements {
			elems = append(elems, buildTrackedNode(el, raw, file, fromExtends))
		}
		return &trackedNode{
			Kind:   kindArray,
			Elems:  elems,
			Origin: orig,
		}

	case hujson.Literal:
		litBytes := append([]byte(nil), []byte(vt)...)
		switch vt.Kind() {
		case 'n':
			return &trackedNode{Kind: kindNull, Raw: litBytes, Origin: orig}
		case 't', 'f':
			return &trackedNode{Kind: kindBool, Raw: litBytes, Origin: orig}
		case '0':
			return &trackedNode{Kind: kindNumber, Raw: litBytes, Origin: orig}
		case '"':
			return &trackedNode{Kind: kindString, Raw: litBytes, Str: vt.String(), Origin: orig}
		default:
			return &trackedNode{Kind: kindNull, Raw: litBytes, Origin: orig}
		}

	default:
		return &trackedNode{Kind: kindNull, Raw: []byte("null"), Origin: orig}
	}
}

func (n *trackedNode) clone() *trackedNode {
	if n == nil {
		return nil
	}
	cp := *n
	if n.Raw != nil {
		cp.Raw = slices.Clone(n.Raw)
	}
	if n.Members != nil {
		cp.Members = make([]trackedMember, len(n.Members))
		for i, m := range n.Members {
			cp.Members[i] = trackedMember{
				Key:       m.Key,
				KeyOrigin: m.KeyOrigin,
				Value:     m.Value.clone(),
			}
		}
	}
	if n.Elems != nil {
		cp.Elems = make([]*trackedNode, len(n.Elems))
		for i, el := range n.Elems {
			cp.Elems[i] = el.clone()
		}
	}
	return &cp
}

func (n *trackedNode) getMember(key string) (*trackedNode, Origin, bool) {
	if n == nil || n.Kind != kindObject {
		return nil, Origin{}, false
	}
	for i := range n.Members {
		if n.Members[i].Key == key {
			return n.Members[i].Value, n.Members[i].KeyOrigin, true
		}
	}
	return nil, Origin{}, false
}

func (n *trackedNode) setMember(key string, keyOrig Origin, val *trackedNode) {
	if n == nil || n.Kind != kindObject {
		return
	}
	for i := range n.Members {
		if n.Members[i].Key == key {
			n.Members[i].KeyOrigin = keyOrig
			n.Members[i].Value = val
			return
		}
	}
	n.Members = append(n.Members, trackedMember{
		Key:       key,
		KeyOrigin: keyOrig,
		Value:     val,
	})
}

func (n *trackedNode) deleteMember(key string) {
	if n == nil || n.Kind != kindObject {
		return
	}
	for i := range n.Members {
		if n.Members[i].Key == key {
			n.Members = slices.Delete(n.Members, i, i+1)
			return
		}
	}
}

func (n *trackedNode) objectID() (string, bool) {
	if n == nil || n.Kind != kindObject {
		return "", false
	}
	v, _, ok := n.getMember("id")
	if !ok || v == nil || v.Kind != kindString || v.Str == "" {
		return "", false
	}
	return v.Str, true
}

// mergeTrackedNodes merges overlay on top of base per 02 §4 Stage 2,
// preserving original Origin metadata on every node.
func mergeTrackedNodes(base, overlay *trackedNode) *trackedNode {
	if base == nil {
		return overlay.clone()
	}
	if overlay == nil {
		return base.clone()
	}
	if base.Kind != kindObject || overlay.Kind != kindObject {
		return overlay.clone()
	}

	out := base.clone()
	// Note: out.Origin remains base.Origin unless overlay replaces scalar;
	// member origins come from whichever file contributed each member.
	for _, om := range overlay.Members {
		if om.Value != nil && om.Value.Kind == kindNull {
			out.deleteMember(om.Key)
			continue
		}
		bm, _, exists := out.getMember(om.Key)
		if !exists {
			out.setMember(om.Key, om.KeyOrigin, om.Value.clone())
			continue
		}
		if bm.Kind == kindObject && om.Value.Kind == kindObject {
			out.setMember(om.Key, om.KeyOrigin, mergeTrackedNodes(bm, om.Value))
			continue
		}
		if bm.Kind == kindArray && om.Value.Kind == kindArray && mergeByIDArrays[om.Key] {
			out.setMember(om.Key, om.KeyOrigin, mergeArrayByID(bm, om.Value))
			continue
		}
		out.setMember(om.Key, om.KeyOrigin, om.Value.clone())
	}
	return out
}

func mergeArrayByID(base, overlay *trackedNode) *trackedNode {
	out := base.clone()
	for _, oe := range overlay.Elems {
		id, hasID := oe.objectID()
		if !hasID {
			out.Elems = append(out.Elems, oe.clone())
			continue
		}
		matched := -1
		for i, be := range out.Elems {
			if bid, ok := be.objectID(); ok && bid == id {
				matched = i
				break
			}
		}
		if matched >= 0 {
			out.Elems[matched] = mergeTrackedNodes(out.Elems[matched], oe)
		} else {
			out.Elems = append(out.Elems, oe.clone())
		}
	}
	return out
}

func (n *trackedNode) toStandardJSON() ([]byte, error) {
	var buf bytes.Buffer
	if err := n.writeJSON(&buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func (n *trackedNode) writeJSON(buf *bytes.Buffer) error {
	if n == nil {
		buf.WriteString("null")
		return nil
	}
	switch n.Kind {
	case kindNull, kindBool, kindNumber:
		if len(n.Raw) == 0 {
			buf.WriteString("null")
		} else {
			buf.Write(n.Raw)
		}
	case kindString:
		b, err := json.Marshal(n.Str)
		if err != nil {
			return err
		}
		buf.Write(b)
	case kindArray:
		buf.WriteByte('[')
		for i, el := range n.Elems {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := el.writeJSON(buf); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case kindObject:
		buf.WriteByte('{')
		for i, m := range n.Members {
			if i > 0 {
				buf.WriteByte(',')
			}
			kb, err := json.Marshal(m.Key)
			if err != nil {
				return err
			}
			buf.Write(kb)
			buf.WriteByte(':')
			if err := m.Value.writeJSON(buf); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		buf.WriteString("null")
	}
	return nil
}

func lookupOrigin(root *trackedNode, tokens []string, preferKeyOrigin bool) Origin {
	if root == nil {
		return Origin{}
	}
	cur := root
	lastOrig := root.Origin
	for i, tok := range tokens {
		isLast := i == len(tokens)-1
		switch cur.Kind {
		case kindObject:
			val, keyOrig, ok := cur.getMember(tok)
			if !ok {
				return lastOrig
			}
			if isLast && preferKeyOrigin {
				return keyOrig
			}
			cur = val
			lastOrig = cur.Origin
		case kindArray:
			idx := parseArrayIdx(tok)
			if idx < 0 || idx >= len(cur.Elems) {
				return lastOrig
			}
			cur = cur.Elems[idx]
			lastOrig = cur.Origin
		default:
			return lastOrig
		}
	}
	return lastOrig
}

func (n *trackedNode) toInterface() any {
	if n == nil {
		return nil
	}
	switch n.Kind {
	case kindNull:
		return nil
	case kindBool:
		return string(n.Raw) == "true"
	case kindNumber:
		return json.Number(string(n.Raw))
	case kindString:
		return n.Str
	case kindArray:
		out := make([]any, len(n.Elems))
		for i, el := range n.Elems {
			out[i] = el.toInterface()
		}
		return out
	case kindObject:
		out := make(map[string]any, len(n.Members))
		for _, m := range n.Members {
			out[m.Key] = m.Value.toInterface()
		}
		return out
	default:
		return nil
	}
}

func formatPtr(tokens ...string) string {
	return formatJSONPointer(tokens)
}

func appendPtr(base string, tokens ...string) string {
	suffix := formatJSONPointer(tokens)
	if base == "" {
		return suffix
	}
	return base + suffix
}

func (n *trackedNode) findPathOrigin(tokens ...string) Origin {
	return lookupOrigin(n, tokens, false)
}

func (n *trackedNode) memberExists(tokens ...string) bool {
	if n == nil {
		return false
	}
	cur := n
	for _, tok := range tokens {
		switch cur.Kind {
		case kindObject:
			next, _, ok := cur.getMember(tok)
			if !ok {
				return false
			}
			cur = next
		case kindArray:
			idx := parseArrayIdx(tok)
			if idx < 0 || idx >= len(cur.Elems) {
				return false
			}
			cur = cur.Elems[idx]
		default:
			return false
		}
	}
	return true
}

func makeStringNode(s string, orig Origin) *trackedNode {
	b, _ := json.Marshal(s)
	return &trackedNode{
		Kind:   kindString,
		Raw:    b,
		Str:    s,
		Origin: orig,
	}
}

func makeObjectNode(orig Origin, members ...trackedMember) *trackedNode {
	return &trackedNode{
		Kind:    kindObject,
		Members: members,
		Origin:  orig,
	}
}

func makeArrayNode(orig Origin, elems ...*trackedNode) *trackedNode {
	return &trackedNode{
		Kind:   kindArray,
		Elems:  elems,
		Origin: orig,
	}
}

func ensureDefaultOrigin() Origin {
	return Origin{File: "<default>", Line: 0, Column: 0}
}

func (n *trackedNode) strField(key string) (string, Origin, bool) {
	v, _, ok := n.getMember(key)
	if !ok || v == nil || v.Kind != kindString {
		return "", Origin{}, false
	}
	return v.Str, v.Origin, true
}

func (n *trackedNode) boolFieldDefaultTrue(key string) bool {
	v, _, ok := n.getMember(key)
	if !ok || v == nil || v.Kind != kindBool {
		return true
	}
	return string(v.Raw) == "true"
}

func (n *trackedNode) rawFloat() (float64, error) {
	if n == nil || n.Kind != kindNumber {
		return 0, fmt.Errorf("expected number")
	}
	return strconv.ParseFloat(string(n.Raw), 64)
}
