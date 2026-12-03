package main

import (
	"errors"
	"fmt"
	"strings"

	"golang.org/x/sys/windows"
	winreg "golang.org/x/sys/windows/registry"
)

// The MS OS descriptor registers this application GUID on MI_02.
var statusGUID = windows.GUID{Data1: 0xc2aea90f, Data2: 0x360b, Data3: 0x4643, Data4: [8]byte{0xac, 0xfa, 0x05, 0x97, 0xf4, 0x39, 0xec, 0x54}}
var comPortGUID = windows.GUID{Data1: 0x86e0d1e0, Data2: 0x8089, Data3: 0x11d0, Data4: [8]byte{0x9c, 0xe4, 0x08, 0x00, 0x3e, 0x30, 0x1f, 0x73}}
var deviceParent = windows.DEVPROPKEY{ // DEVPKEY_Device_Parent, a PnP instance ID
	FmtID: windows.DEVPROPGUID{Data1: 0x4340a6c5, Data2: 0x93fa, Data3: 0x4706, Data4: [8]byte{0x97, 0x2c, 0x7b, 0x64, 0x80, 0x08, 0xa5, 0xa7}}, PID: 8,
}

const (
	statusHardwareID = `USB\VID_1209&PID_0001&MI_02`
	cdcHardwareID    = `USB\VID_1209&PID_0001&MI_00`
)

type usbChild struct {
	parent string
	name   string // WinUSB device path or CDC PortName
}

func statusPath(tty string) (string, error) {
	status, err := usbChildren(&statusGUID, statusHardwareID)
	if err != nil {
		return "", fmt.Errorf("enumerate ZFlashCore WinUSB interfaces: %w", err)
	}
	if len(status) == 0 {
		return "", fmt.Errorf("%w: no present WinUSB status interface for 1209:0001 MI_02", errNoEP0)
	}
	var ports []usbChild
	if tty != "" {
		if tty, err = comName(tty); err != nil {
			return "", err
		}
		ports, err = usbChildren(&comPortGUID, cdcHardwareID)
		if err != nil {
			return "", fmt.Errorf("enumerate ZFlashCore COM ports: %w", err)
		}
	}
	return selectStatusPath(tty, status, ports)
}

func selectStatusPath(tty string, status, ports []usbChild) (string, error) {
	var parent, path string
	if tty != "" {
		for _, port := range ports {
			if strings.EqualFold(port.name, tty) {
				parent = port.parent
				break
			}
		}
		if parent == "" {
			return "", fmt.Errorf("%w: %s has no present ZFlashCore CDC interface", errNoEP0, tty)
		}
	}
	for _, child := range status {
		if parent != "" && !strings.EqualFold(parent, child.parent) {
			continue
		}
		if path != "" {
			if tty != "" {
				return "", fmt.Errorf("%s has multiple matching WinUSB status paths", tty)
			}
			return "", errors.New("multiple matching ZFlashCore WinUSB interfaces; select the device with --tty COMn")
		}
		path = child.name
	}
	if path == "" {
		return "", fmt.Errorf("%w: no matching WinUSB status interface for %s", errNoEP0, tty)
	}
	return path, nil
}

// Match hardware IDs on the devnode. Windows documents the interface path
// as opaque; retrieve it for that exact instance and application GUID.
func usbChildren(guid *windows.GUID, hwID string) ([]usbChild, error) {
	set, err := windows.SetupDiGetClassDevsEx(guid, "", 0, windows.DIGCF_PRESENT|windows.DIGCF_DEVICEINTERFACE, 0, "")
	if err != nil {
		return nil, fmt.Errorf("SetupDiGetClassDevsExW(%s): %w", guid, err)
	}
	defer set.Close()
	var children []usbChild
	for i := 0; ; i++ {
		dev, err := set.EnumDeviceInfo(i)
		if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
			return children, nil
		}
		if err != nil {
			return nil, fmt.Errorf("SetupDiEnumDeviceInfo(%d): %w", i, err)
		}
		value, err := set.DeviceRegistryProperty(dev, windows.SPDRP_HARDWAREID)
		if errors.Is(err, windows.ERROR_INVALID_DATA) {
			continue // no hardware IDs on this node
		}
		if err != nil {
			return nil, err
		}
		ids, _ := value.([]string)
		if !matchesHardwareID(ids, hwID) {
			continue
		}
		parent, err := windows.SetupDiGetDeviceProperty(set, dev, &deviceParent)
		if err != nil {
			return nil, err
		}
		parentID, _ := parent.(string)
		if parentID == "" {
			return nil, fmt.Errorf("missing USB parent of %s", hwID)
		}
		if hwID == cdcHardwareID {
			key, err := set.OpenDevRegKey(dev, windows.DICS_FLAG_GLOBAL, 0, windows.DIREG_DEV, windows.KEY_QUERY_VALUE)
			if err != nil {
				return nil, err
			}
			port, _, err := winreg.Key(key).GetStringValue("PortName")
			winreg.Key(key).Close()
			if err != nil {
				return nil, err
			}
			children = append(children, usbChild{parentID, port})
			continue
		}
		service, err := set.DeviceRegistryProperty(dev, windows.SPDRP_SERVICE)
		if errors.Is(err, windows.ERROR_INVALID_DATA) {
			continue // no function driver
		}
		if err != nil {
			return nil, err
		}
		driver, _ := service.(string)
		if !strings.EqualFold(driver, "WinUSB") {
			continue
		}
		instance, err := set.DeviceInstanceID(dev)
		if err != nil {
			return nil, err
		}
		paths, err := windows.CM_Get_Device_Interface_List(instance, guid, windows.CM_GET_DEVICE_INTERFACE_LIST_PRESENT)
		if errors.Is(err, windows.ERROR_NO_SUCH_DEVICE_INTERFACE) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, path := range paths {
			children = append(children, usbChild{parentID, path})
		}
	}
}

func matchesHardwareID(ids []string, want string) bool {
	for _, id := range ids {
		if strings.EqualFold(id, want) {
			return true
		}
	}
	return false
}
