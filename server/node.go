package server

import (
	"log"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/gopcua/opcua/id"
	"github.com/gopcua/opcua/server/attrs"
	"github.com/gopcua/opcua/server/refs"
	"github.com/gopcua/opcua/ua"
)

type Attributes map[ua.AttributeID]*ua.DataValue

type References []*ua.ReferenceDescription

type ValueFunc func() *ua.DataValue

type AttrValue struct {
	Value           *ua.DataValue
	SourceTimestamp time.Time
}

func NewAttrValue(v *ua.DataValue) *AttrValue {
	return &AttrValue{Value: v}

}

func DataValueFromValue(val any) *ua.DataValue {
	// if we already have a data value, just return it.
	switch v := val.(type) {
	case *ua.DataValue:
		return v
	case ua.DataValue:
		return &v
	case ua.Variant:
		return &ua.DataValue{
			EncodingMask:    ua.DataValueValue,
			Value:           &v,
			SourceTimestamp: time.Now(),
		}
	case *ua.Variant:
		return &ua.DataValue{
			EncodingMask:    ua.DataValueValue,
			Value:           v,
			SourceTimestamp: time.Now(),
		}
	case int:
		return &ua.DataValue{
			EncodingMask:    ua.DataValueValue,
			Value:           ua.MustVariant(int32(v)),
			SourceTimestamp: time.Now(),
		}

	}

	v := ua.MustVariant(val)
	return &ua.DataValue{
		EncodingMask:    ua.DataValueValue,
		Value:           v,
		SourceTimestamp: time.Now(),
	}
}

// Attribute, Access, Value and SetAttribute may be called on a Node from any
// goroutine: Read requests and subscription deliveries read a node on the
// server's goroutines while the application changes it.
type Node struct {
	id     *ua.NodeID
	attrMu sync.RWMutex // guards attr and val; never held while calling the value function
	attr   Attributes
	refsMu sync.RWMutex
	refs   References
	val    ValueFunc

	ns NameSpace
}

func NewNode(id *ua.NodeID, attr Attributes, refs References, val ValueFunc) *Node {
	n := &Node{id: id, attr: attr, refs: refs, val: val}
	n.sanitize()
	return n
}

func NewFolderNode(nodeID *ua.NodeID, name string) *Node {
	reftype := ua.NewTwoByteNodeID(uint8(id.HasComponent)) // folder
	eoid := ua.NewNumericExpandedNodeID(nodeID.Namespace(), id.ObjectsFolder)
	typedef := ua.NewNumericExpandedNodeID(0, id.ObjectsFolder)
	n := NewNode(
		nodeID,
		map[ua.AttributeID]*ua.DataValue{
			ua.AttributeIDNodeClass:     DataValueFromValue(uint32(ua.NodeClassObject)),
			ua.AttributeIDBrowseName:    DataValueFromValue(attrs.BrowseName(name)),
			ua.AttributeIDDisplayName:   DataValueFromValue(attrs.DisplayName(name, name)),
			ua.AttributeIDDescription:   DataValueFromValue(attrs.DisplayName(name, name)),
			ua.AttributeIDEventNotifier: DataValueFromValue(int16(0)),
		},
		[]*ua.ReferenceDescription{{
			ReferenceTypeID: reftype,
			IsForward:       true,
			NodeID:          eoid,
			BrowseName:      &ua.QualifiedName{NamespaceIndex: nodeID.Namespace(), Name: name},
			DisplayName:     &ua.LocalizedText{EncodingMask: ua.LocalizedTextText, Text: name},
			NodeClass:       ua.NodeClassObject,
			TypeDefinition:  typedef,
		}},
		nil,
	)
	return n
}

func NewVariableNode(nodeID *ua.NodeID, name string, value any) *Node {
	//eoid := ua.NewNumericExpandedNodeID(nodeID.Namespace(), nodeID.IntID())
	vf, ok := value.(func() *ua.DataValue)
	if !ok {
		typedef := ua.NewNumericExpandedNodeID(0, id.VariableNode)
		n := NewNode(
			nodeID,
			map[ua.AttributeID]*ua.DataValue{
				ua.AttributeIDNodeClass:     DataValueFromValue(uint32(ua.NodeClassVariable)),
				ua.AttributeIDBrowseName:    DataValueFromValue(attrs.BrowseName(name)),
				ua.AttributeIDDisplayName:   DataValueFromValue(attrs.DisplayName(name, name)),
				ua.AttributeIDDescription:   DataValueFromValue(attrs.DisplayName(name, name)),
				ua.AttributeIDDataType:      DataValueFromValue(typedef),
				ua.AttributeIDEventNotifier: DataValueFromValue(int16(0)),
			},
			[]*ua.ReferenceDescription{},
			func() *ua.DataValue {
				return DataValueFromValue(value)
			},
		)
		dvFunc, ok := value.(ValueFunc)
		if ok {
			n.val = dvFunc
		}
		return n
	}
	typedef := ua.NewNumericExpandedNodeID(0, id.VariableNode)
	n := NewNode(
		nodeID,
		map[ua.AttributeID]*ua.DataValue{
			ua.AttributeIDNodeClass:     DataValueFromValue(uint32(ua.NodeClassVariable)),
			ua.AttributeIDBrowseName:    DataValueFromValue(attrs.BrowseName(name)),
			ua.AttributeIDDisplayName:   DataValueFromValue(attrs.DisplayName(name, name)),
			ua.AttributeIDDescription:   DataValueFromValue(attrs.DisplayName(name, name)),
			ua.AttributeIDDataType:      DataValueFromValue(typedef),
			ua.AttributeIDEventNotifier: DataValueFromValue(int16(0)),
		},
		[]*ua.ReferenceDescription{},
		vf,
	)
	return n
}

func (n *Node) sanitize() {
	if n.attr == nil {
		n.attr = Attributes{}
	}
	if n.attr[ua.AttributeIDBrowseName] == nil {
		n.SetBrowseName("")
	}
	if n.attr[ua.AttributeIDDisplayName] == nil {
		n.SetDisplayName("", "")
	}
	if n.DisplayName().Text == "" {
		n.SetDisplayName(n.BrowseName().Name, "")
	} else {
		// A Read encodes the stored text by its mask, and DisplayName only
		// sets the mask on a copy, so store a masked copy before the node is shared.
		n.attr[ua.AttributeIDDisplayName] = maskedText(n.attr[ua.AttributeIDDisplayName])
	}
	if n.attr[ua.AttributeIDDescription] == nil {
		n.SetDescription("", "")
	} else {
		n.attr[ua.AttributeIDDescription] = maskedText(n.attr[ua.AttributeIDDescription])
	}
	//if n.attr[ua.AttributeIDDataType] == nil {
	//n.attr[ua.AttributeIDDataType] = ua.MustVariant(ua.NewTwoByteExpandedNodeID(0))
	//}
}

func (n *Node) ID() *ua.NodeID {
	return n.id
}

func (n *Node) Value() *ua.DataValue {
	vf := n.valueFunc()
	if vf == nil {
		return nil
	}
	return vf()
}

// valueFunc returns the value function, to be called without attrMu held.
func (n *Node) valueFunc() ValueFunc {
	n.attrMu.RLock()
	defer n.attrMu.RUnlock()
	return n.val
}

// storedAttr returns the stored value of an attribute other than Value.
func (n *Node) storedAttr(id ua.AttributeID) *ua.DataValue {
	n.attrMu.RLock()
	defer n.attrMu.RUnlock()
	return n.attr[id]
}

func (n *Node) Attribute(id ua.AttributeID) (*AttrValue, error) {
	switch {
	case id == ua.AttributeIDValue:
		if vf := n.valueFunc(); vf != nil {
			val := vf()
			if val == nil {
				return nil, ua.StatusBadAttributeIDInvalid
			}
			return NewAttrValue(val), nil
		}
		return nil, ua.StatusBadAttributeIDInvalid
	default:
		if v := n.storedAttr(id); v != nil {
			return NewAttrValue(v), nil
		}
		return nil, ua.StatusBadAttributeIDInvalid
	}
}

func (n *Node) SetAttribute(id ua.AttributeID, val *ua.DataValue) error {
	n.attrMu.Lock()
	defer n.attrMu.Unlock()

	switch id {
	case ua.AttributeIDValue:

		// TODO: probably need to do some type checking here.
		// And some permissions tests
		n.val = func() *ua.DataValue {
			return val
		}
	case ua.AttributeIDDisplayName, ua.AttributeIDDescription:
		n.attr[id] = maskedText(val)
	default:
		n.attr[id] = val
	}

	return nil
}

// maskedText returns val with its LocalizedText's encoding mask set, on a copy.
// A Read encodes a LocalizedText by its mask alone, so text stored without one
// (by the application or a client Write) would otherwise read back as empty.
func maskedText(val *ua.DataValue) *ua.DataValue {
	if val == nil || val.Value == nil {
		return val
	}
	lt, ok := val.Value.Value().(*ua.LocalizedText)
	if !ok || lt == nil {
		return val
	}
	text := *lt
	text.UpdateMask()
	dv := *val
	dv.Value = ua.MustVariant(&text)
	return &dv
}

// localizedText returns a masked copy of a stored LocalizedText attribute, or
// empty text if the attribute is missing or holds another type (the Write
// service stores client values unvalidated).
func (n *Node) localizedText(id ua.AttributeID) *ua.LocalizedText {
	v := n.storedAttr(id)
	if v == nil || v.Value == nil {
		return &ua.LocalizedText{}
	}
	lt, ok := v.Value.Value().(*ua.LocalizedText)
	if !ok || lt == nil {
		return &ua.LocalizedText{}
	}
	// Set the mask on a copy: the stored text is shared with every other read.
	val := *lt
	val.UpdateMask()
	return &val
}

func (n *Node) BrowseName() *ua.QualifiedName {
	v := n.storedAttr(ua.AttributeIDBrowseName)
	if v == nil || v.Value.Value() == nil {
		return &ua.QualifiedName{}
	}
	return v.Value.Value().(*ua.QualifiedName)
}

func (n *Node) SetBrowseName(s string) {
	n.attrMu.Lock()
	defer n.attrMu.Unlock()
	n.attr[ua.AttributeIDBrowseName] = DataValueFromValue(&ua.QualifiedName{Name: s})
}

func (n *Node) DisplayName() *ua.LocalizedText {
	return n.localizedText(ua.AttributeIDDisplayName)
}

func (n *Node) SetDisplayName(text, locale string) {
	lt := &ua.LocalizedText{Text: text, Locale: locale}
	lt.UpdateMask()
	n.attrMu.Lock()
	defer n.attrMu.Unlock()
	n.attr[ua.AttributeIDDisplayName] = DataValueFromValue(lt)
}

func (n *Node) Description() *ua.LocalizedText {
	return n.localizedText(ua.AttributeIDDescription)
}

func (n *Node) SetDescription(text, locale string) {
	lt := &ua.LocalizedText{Text: text, Locale: locale}
	lt.UpdateMask()
	n.attrMu.Lock()
	defer n.attrMu.Unlock()
	n.attr[ua.AttributeIDDescription] = DataValueFromValue(lt)
}

func (n *Node) DataType() *ua.ExpandedNodeID {
	if n == nil {
		log.Printf("n was nil!")
		return ua.NewTwoByteExpandedNodeID(0)
	}
	v := n.storedAttr(ua.AttributeIDDataType)
	if v == nil || v.Value.Value() == nil {
		// if we have a type definition, return that?
		for _, r := range n.referenceSnapshot() {
			if r.ReferenceTypeID == nil {
				log.Printf("reftypeid was nil!")
			}
			if r.ReferenceTypeID.IntID() == id.HasTypeDefinition && r.IsForward {
				return r.NodeID
			}
		}
		return ua.NewTwoByteExpandedNodeID(0)
	}
	// The attribute value is not guaranteed to be an ExpandedNodeID: the Write
	// service stores client-supplied values unvalidated (Node.SetAttribute),
	// and the DataType attribute is spec-typed NodeId (Part 3, 5.6.2), so even
	// a well-behaved client write stores a *ua.NodeID here. An unchecked
	// assertion lets one such write panic the server on the next Browse that
	// resolves a reference to this node.
	switch id := v.Value.Value().(type) {
	case *ua.ExpandedNodeID:
		return id
	case *ua.NodeID:
		return ua.NewExpandedNodeID(id, "", 0)
	default:
		return ua.NewTwoByteExpandedNodeID(0)
	}
}

func (n *Node) SetNodeClass(nc ua.NodeClass) {
	n.attrMu.Lock()
	defer n.attrMu.Unlock()
	n.attr[ua.AttributeIDNodeClass] = DataValueFromValue(uint32(nc))
}

func (n *Node) NodeClass() ua.NodeClass {
	v := n.storedAttr(ua.AttributeIDNodeClass)
	if v == nil || v.Value.Value() == nil {
		return ua.NodeClassObject
	}
	vi32, ok := v.Value.Value().(int32)
	if !ok {
		vui32, ok := v.Value.Value().(uint32)
		if !ok {
			return ua.NodeClassObject
		}
		return ua.NodeClass(int32(vui32))
	}
	return ua.NodeClass(vi32)

}

func (n *Node) AddObject(o *Node) *Node {
	attr, _ := o.attrSnapshot()
	nn := &Node{
		id:   o.id,
		attr: attr,
		refs: o.referenceSnapshot(),
	}
	nn.SetNodeClass(ua.NodeClassObject)
	n.appendReference(refs.Organizes(nn.id, nn.BrowseName().Name, nn.DisplayName().Text, nn.DataType()))
	return n.ns.AddNode(nn)
}

func (n *Node) AddVariable(o *Node) *Node {
	attr, val := o.attrSnapshot()
	nn := &Node{
		id:   o.id,
		attr: attr,
		refs: o.referenceSnapshot(),
		val:  val,
	}
	nn.SetNodeClass(ua.NodeClassVariable)
	n.appendReference(refs.Organizes(nn.id, nn.BrowseName().Name, nn.DisplayName().Text, nn.DataType()))
	return nn
}

type RefType int

const (
	RefTypeIDHasComponent = id.HasComponent
	RefTypeIDOrganizes    = id.Organizes
)

func (n *Node) AddRef(o *Node, rt RefType, forward bool) {
	//eoid := ua.NewNumericExpandedNodeID(o.ns.ID(), o.)
	eoid := ua.NewExpandedNodeID(o.ID(), "", 0)

	ref := ua.ReferenceDescription{
		ReferenceTypeID: ua.NewNumericNodeID(0, uint32(rt)), //o.refs[0].ReferenceTypeID,
		IsForward:       forward,
		NodeID:          eoid,
		BrowseName:      o.BrowseName(),
		DisplayName:     o.DisplayName(),
		NodeClass:       o.NodeClass(),
		TypeDefinition:  o.DataType(),
	}
	n.appendReference(&ref)
}

func (n *Node) appendReference(ref *ua.ReferenceDescription) {
	n.refsMu.Lock()
	n.refs = append(n.refs, ref)
	n.refsMu.Unlock()
}

// attrSnapshot copies the attribute map and returns the value function.
func (n *Node) attrSnapshot() (Attributes, ValueFunc) {
	n.attrMu.RLock()
	defer n.attrMu.RUnlock()
	return maps.Clone(n.attr), n.val
}

func (n *Node) referenceSnapshot() References {
	if n == nil {
		return nil
	}
	n.refsMu.RLock()
	defer n.refsMu.RUnlock()
	return slices.Clone(n.refs)
}

// Access returns true if the node has the access level requested.
// It checks both the UserAccessLevel and AccessLevel attributes.
// If neither are present, it assumes global access and returns true.
//
// I'm not sure what the best way to implement "user" specific access levels
// is presently.  Will need functioning user authentication first, and then a way to
// pass it into the nodes user access attribute so it can be checked properly.
func (n *Node) Access(flag ua.AccessLevelType) bool {

	access, err := n.Attribute(ua.AttributeIDUserAccessLevel)
	if err == nil { // if we have a user access level, we need to check it.
		val0 := access.Value.Value.Value()
		val, ok := val0.(uint8)
		if !ok {
			return false
		}
		if val&uint8(flag) == 0 {
			return false
		}
	}
	access, err = n.Attribute(ua.AttributeIDAccessLevel)
	if err == nil { // if we have an access level, we need to check it.
		val0 := access.Value.Value.Value()
		val, ok := val0.(uint8)
		if !ok {
			return false
		}

		if val&uint8(flag) == 0 {
			return false
		}
	}
	return true

}
