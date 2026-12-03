package main

import (
	"reflect"
	"testing"
)

func TestParseADBDevices(t *testing.T) {
	listing := "List of devices attached\r\n" +
		"demo-one\tdevice product:demo model:Tablet device:demo transport_id:2\r\n" +
		"demo-two\tunauthorized transport_id:4\r\n" +
		"demo-three\toffline\r\n"
	want := []adbDevice{
		{serial: "demo-one", state: "device", model: "Tablet", transportID: "2"},
		{serial: "demo-two", state: "unauthorized", transportID: "4"},
		{serial: "demo-three", state: "offline"},
	}
	if got := parseADBDevices(listing); !reflect.DeepEqual(got, want) {
		t.Fatalf("parseADBDevices() = %+v, want %+v", got, want)
	}
}

func TestSelectedDeviceIndex(t *testing.T) {
	first := adbDevice{serial: "same-serial", transportID: "2"}
	second := adbDevice{serial: "same-serial", transportID: "4"}
	tests := []struct {
		name     string
		devices  []adbDevice
		previous adbDevice
		want     int
	}{
		{name: "one connection", devices: []adbDevice{first}, want: 0},
		{name: "multiple connections require selection", devices: []adbDevice{first, second}, want: -1},
		{name: "retains exact connection", devices: []adbDevice{first, second}, previous: second, want: 1},
		{name: "removed connection does not switch targets", devices: []adbDevice{first}, previous: second, want: -1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := selectedDeviceIndex(test.devices, test.previous); got != test.want {
				t.Fatalf("selectedDeviceIndex() = %d, want %d", got, test.want)
			}
		})
	}
}
