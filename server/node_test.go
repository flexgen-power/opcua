package server

import (
	"sync"
	"testing"

	"github.com/gopcua/opcua/id"
	"github.com/gopcua/opcua/ua"
	"github.com/stretchr/testify/require"
)

// TestDescriptionIsLocalizedText checks that nodes built by NewVariableNode
// and NewFolderNode store a LocalizedText in the Description attribute.
// Previously they stored a uint32 NodeClass, so reading the attribute through
// Node.Description() panicked on the type assertion.
func TestDescriptionIsLocalizedText(t *testing.T) {
	v := NewVariableNode(ua.NewNumericNodeID(1, 100), "temperature", int32(7))
	require.Equal(t, "temperature", v.Description().Text)

	f := NewFolderNode(ua.NewNumericNodeID(1, 101), "sensors")
	require.Equal(t, "sensors", f.Description().Text)
}

// TestDataTypeSurvivesClientWrite checks that DataType() tolerates a value
// written by a client. The Write service stores client-supplied values
// without validation, and the DataType attribute is spec-typed NodeId, so a
// write stores a *ua.NodeID where DataType() previously asserted
// *ua.ExpandedNodeID — panicking the server on the next Browse that resolved
// a reference to the node.
func TestDataTypeSurvivesClientWrite(t *testing.T) {
	n := NewVariableNode(ua.NewNumericNodeID(1, 102), "count", int32(0))

	// what AttributeService.Write does with a client WriteValue for the
	// DataType attribute. The returned status is ignored: SetAttribute
	// stores the value regardless.
	_ = n.SetAttribute(ua.AttributeIDDataType, DataValueFromValue(ua.NewNumericNodeID(0, id.Int32)))

	dt := n.DataType()
	require.NotNil(t, dt)
	require.NotNil(t, dt.NodeID)
	require.Equal(t, uint32(id.Int32), dt.NodeID.IntID())
}
func TestNamespaceAttributeDataTypeReturnsNodeID(t *testing.T) {
	ns := NewNameSpace("test")
	nodeID := ua.NewStringNodeID(1, "x")

	n := NewNode(
		nodeID,
		Attributes{
			ua.AttributeIDBrowseName:  DataValueFromValue(&ua.QualifiedName{Name: "x"}),
			ua.AttributeIDDisplayName: DataValueFromValue(&ua.LocalizedText{Text: "x"}),
			ua.AttributeIDNodeClass:   DataValueFromValue(uint32(ua.NodeClassVariable)),
			ua.AttributeIDDataType:    DataValueFromValue(ua.NewNumericExpandedNodeID(0, id.Double)),
		},
		nil,
		nil,
	)

	ns.AddNode(n)

	dv := ns.Attribute(nodeID, ua.AttributeIDDataType)

	require.Equal(t, ua.StatusOK, dv.Status)
	require.NotNil(t, dv.Value.NodeID())
	require.Equal(t, ua.TypeIDNodeID, dv.Value.Type())
	require.Equal(t, uint32(id.Double), dv.Value.NodeID().IntID())
}

func TestNamespaceAttributeMissingNodeClassReturnsBadAttributeIDInvalid(t *testing.T) {
	ns := NewNameSpace("test")
	nodeID := ua.NewStringNodeID(1, "x")

	n := NewNode(
		nodeID,
		Attributes{
			ua.AttributeIDBrowseName:  DataValueFromValue(&ua.QualifiedName{Name: "x"}),
			ua.AttributeIDDisplayName: DataValueFromValue(&ua.LocalizedText{Text: "x"}),
		},
		nil,
		nil,
	)

	ns.AddNode(n)

	require.NotPanics(t, func() {
		dv := ns.Attribute(nodeID, ua.AttributeIDNodeClass)
		require.Equal(t, ua.StatusBadAttributeIDInvalid, dv.Status)
	})
}

// TestNodeAttributesAreSafeForConcurrentUse changes a node's attributes and
// value while another goroutine reads them, as Read requests and subscription
// deliveries do while the application updates a node. Run with -race.
func TestNodeAttributesAreSafeForConcurrentUse(t *testing.T) {
	ns := NewNameSpace("test")
	nodeID := ua.NewStringNodeID(1, "x")
	n := ns.AddNode(NewVariableNode(nodeID, "x", int32(0)))
	access := DataValueFromValue(byte(ua.AccessLevelTypeCurrentRead | ua.AccessLevelTypeCurrentWrite))

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := int32(1); i <= 2000; i++ {
			_ = n.SetAttribute(ua.AttributeIDAccessLevel, access)
			_ = n.SetAttribute(ua.AttributeIDUserAccessLevel, access)
			_ = n.SetAttribute(ua.AttributeIDValue, DataValueFromValue(i))
			n.SetBrowseName("x")
		}
	}()
	for running := true; running; {
		select {
		case <-done:
			running = false
		default:
		}
		require.Equal(t, ua.StatusOK, ns.Attribute(nodeID, ua.AttributeIDValue).Status)
		require.NotNil(t, n.Value())
		require.Equal(t, "x", n.BrowseName().Name)
		require.NotNil(t, n.DataType())
	}
	require.Equal(t, int32(2000), n.Value().Value.Value())
}

// TestAttributeReadsLeaveStoredValuesUnchanged reads a node's NodeClass
// through the namespace and its DisplayName from several goroutines at once,
// along with the stored DisplayName that a Read encodes. Both reads used to
// rewrite the stored value (NodeClass from uint32 to int32, the DisplayName's
// encoding mask), so concurrent reads of a node raced each other. Run with
// -race.
func TestAttributeReadsLeaveStoredValuesUnchanged(t *testing.T) {
	ns := NewNameSpace("test")
	nodeID := ua.NewStringNodeID(1, "x")
	n := ns.AddNode(NewNode(
		nodeID,
		Attributes{
			ua.AttributeIDNodeClass:   DataValueFromValue(uint32(ua.NodeClassVariable)),
			ua.AttributeIDDisplayName: DataValueFromValue(&ua.LocalizedText{Text: "x"}),
		},
		nil,
		nil,
	))
	want := &ua.LocalizedText{EncodingMask: ua.LocalizedTextText, Text: "x"}

	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if got := ns.Attribute(nodeID, ua.AttributeIDNodeClass).Value.Value(); got != int32(ua.NodeClassVariable) {
				t.Errorf("NodeClass = %#v, want int32 %d", got, ua.NodeClassVariable)
			}
			if got := n.DisplayName(); *got != *want {
				t.Errorf("DisplayName() = %+v, want %+v", got, want)
			}
			// NewNode sets the mask of a stored text that lacks one, so a Read
			// encodes the text.
			if got := ns.Attribute(nodeID, ua.AttributeIDDisplayName).Value.Value().(*ua.LocalizedText); got.EncodingMask != ua.LocalizedTextText {
				t.Errorf("stored DisplayName mask = %#x, want %#x", got.EncodingMask, ua.LocalizedTextText)
			}
		}()
	}
	wg.Wait()

	nodeClass, err := n.Attribute(ua.AttributeIDNodeClass)
	require.NoError(t, err)
	require.Equal(t, uint32(ua.NodeClassVariable), nodeClass.Value.Value.Value())
}

// Text stored after construction, through SetAttribute or SetDescription, reads
// back with its encoding mask set: a Read encodes a LocalizedText by its mask.
func TestLocalizedTextStoredAfterConstructionIsMasked(t *testing.T) {
	srv := New()
	ns := NewNodeNameSpace(srv, "text")
	node := ns.AddNode(NewVariableNode(ua.NewStringNodeID(ns.ID(), "pump"), "pump", int32(0)))
	unmasked := &ua.LocalizedText{Text: "Pump 1"}
	if err := node.SetAttribute(ua.AttributeIDDisplayName, DataValueFromValue(unmasked)); err != nil {
		t.Fatalf("SetAttribute: %v", err)
	}
	node.SetDescription("Main feeder", "en")
	for attr, want := range map[ua.AttributeID]ua.LocalizedText{
		ua.AttributeIDDisplayName: {EncodingMask: ua.LocalizedTextText, Text: "Pump 1"},
		ua.AttributeIDDescription: {EncodingMask: ua.LocalizedTextText | ua.LocalizedTextLocale, Text: "Main feeder", Locale: "en"},
	} {
		got, ok := ns.Attribute(node.ID(), attr).Value.Value().(*ua.LocalizedText)
		if !ok || *got != want {
			t.Errorf("attribute %v reads %+v, want %+v", attr, got, want)
		}
	}
	if unmasked.EncodingMask != 0 {
		t.Error("SetAttribute changed the caller's LocalizedText")
	}
}

// A client Write can store any type in DisplayName or Description. The
// accessors return empty text for it rather than panic.
func TestLocalizedTextAccessorsTolerateOtherTypes(t *testing.T) {
	node := NewVariableNode(ua.NewStringNodeID(1, "odd"), "odd", int32(0))
	for _, attr := range []ua.AttributeID{ua.AttributeIDDisplayName, ua.AttributeIDDescription} {
		if err := node.SetAttribute(attr, DataValueFromValue("not localized")); err != nil {
			t.Fatalf("SetAttribute: %v", err)
		}
	}
	if got := node.DisplayName(); *got != (ua.LocalizedText{}) {
		t.Errorf("DisplayName = %+v, want empty", got)
	}
	if got := node.Description(); *got != (ua.LocalizedText{}) {
		t.Errorf("Description = %+v, want empty", got)
	}
}
