//
// Copyright 2024 Nestybox, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//

package seccomp

/*
#include <linux/ioctl.h>
#include <linux/seccomp.h>

const unsigned long sysbox_seccomp_ioctl_notif_addfd = SECCOMP_IOCTL_NOTIF_ADDFD;
const unsigned long sysbox_seccomp_addfd_flag_send = SECCOMP_ADDFD_FLAG_SEND;
*/
import "C"

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/nestybox/sysbox-fs/domain"
	"github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

const (
	bpfProgLoadAttrSize   = 72
	bpfProgAttachAttrSize = 20
	bpfProgDetachAttrSize = 12
	bpfMaxInsnCount       = 64
	bpfLicenseMaxLen      = 64
	bpfDeviceLicense      = "Apache"
)

var nativeEndian = func() binary.ByteOrder {
	var x uint16 = 0x1
	if *(*byte)(unsafe.Pointer(&x)) == 0 {
		return binary.BigEndian
	}
	return binary.LittleEndian
}()

var (
	bpfAllowAllOnce  sync.Once
	bpfAllowAllInsts asm.Instructions
	bpfAllowAllBytes []byte
	bpfAllowAllErr   error
)

type bpfProgramKey struct {
	tgid uint32
	fd   int32
}

type bpfProgramHandle struct {
	prog       *ebpf.Program
	cgroupPath string
}

type bpfProgLoadAttr struct {
	progType           uint32
	insnCnt            uint32
	insns              uint64
	license            uint64
	logLevel           uint32
	logSize            uint32
	logBuf             uint64
	kernVersion        uint32
	progFlags          uint32
	progIfIndex        uint32
	expectedAttachType uint32
}

type bpfProgAttachAttr struct {
	targetFd    uint32
	attachBpfFd uint32
	attachType  uint32
	attachFlags uint32
	replaceFd   uint32
}

type bpfProgDetachAttr struct {
	targetFd    uint32
	attachBpfFd uint32
	attachType  uint32
}

type seccompNotifAddfd struct {
	id         uint64
	flags      uint32
	srcfd      uint32
	newfd      uint32
	newfdFlags uint32
}

func (t *syscallTracer) processBpf(
	req *sysRequest,
	fd int32,
	cntr domain.ContainerIface) (*sysResponse, error) {

	_ = cntr

	cmd := uint32(req.Data.Args[0])
	attrAddr := req.Data.Args[1]
	attrSize := uint32(req.Data.Args[2])

	if attrAddr == 0 {
		logrus.Debugf("bpf deny: null attr (pid %d)", req.Pid)
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}

	switch cmd {
	case unix.BPF_PROG_LOAD:
		return t.processBpfProgLoad(req, fd, attrAddr, attrSize)
	case unix.BPF_PROG_ATTACH:
		return t.processBpfProgAttach(req, fd, attrAddr, attrSize)
	case unix.BPF_PROG_DETACH:
		return t.processBpfProgDetach(req, fd, attrAddr, attrSize)
	default:
		logrus.Debugf("bpf deny: unsupported cmd %d (pid %d)", cmd, req.Pid)
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}
}

func (t *syscallTracer) processBpfProgLoad(
	req *sysRequest,
	fd int32,
	attrAddr uint64,
	attrSize uint32) (*sysResponse, error) {

	if attrSize < bpfProgLoadAttrSize {
		logrus.Debugf("bpf prog load deny: attr too small (pid %d, size %d)", req.Pid, attrSize)
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}

	attrBytes, err := t.memParser.ReadSyscallBytesArgs(
		req.Pid,
		[]memParserDataElem{{attrAddr, bpfProgLoadAttrSize, nil}},
	)
	if err != nil || len(attrBytes) == 0 {
		logrus.Debugf("bpf prog load deny: read attr failed (pid %d, err %v)", req.Pid, err)
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}

	attr, err := parseBpfProgLoadAttr([]byte(attrBytes[0]))
	if err != nil {
		logrus.Debugf("bpf prog load deny: parse attr failed (pid %d, err %v)", req.Pid, err)
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}

	if attr.progType != unix.BPF_PROG_TYPE_CGROUP_DEVICE {
		logrus.Debugf("bpf prog load deny: unexpected prog type %d (pid %d)", attr.progType, req.Pid)
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}

	if attr.expectedAttachType != 0 && attr.expectedAttachType != unix.BPF_CGROUP_DEVICE {
		logrus.Debugf("bpf prog load deny: unexpected attach type %d (pid %d)", attr.expectedAttachType, req.Pid)
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}

	if attr.insnCnt == 0 || attr.insnCnt > bpfMaxInsnCount {
		logrus.Debugf("bpf prog load deny: unexpected insn count %d (pid %d)", attr.insnCnt, req.Pid)
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}

	insts, expectedBytes, err := allowAllDeviceFilterProgram()
	if err != nil {
		return nil, fmt.Errorf("bpf program init error: %w", err)
	}

	expectedInsnCnt := uint32(len(expectedBytes) / asm.InstructionSize)
	if attr.insnCnt != expectedInsnCnt {
		logrus.Debugf("bpf prog load deny: insn count mismatch %d != %d (pid %d)",
			attr.insnCnt, expectedInsnCnt, req.Pid)
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}

	if attr.insns == 0 || attr.license == 0 {
		logrus.Debugf("bpf prog load deny: missing pointers (pid %d)", req.Pid)
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}

	rawInsns, err := t.memParser.ReadSyscallBytesArgs(
		req.Pid,
		[]memParserDataElem{{attr.insns, len(expectedBytes), nil}},
	)
	if err != nil || len(rawInsns) == 0 {
		logrus.Debugf("bpf prog load deny: read insns failed (pid %d, err %v)", req.Pid, err)
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}

	if !bytes.Equal([]byte(rawInsns[0]), expectedBytes) {
		logrus.Debugf("bpf prog load deny: program mismatch (pid %d)", req.Pid)
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}

	license, err := t.memParser.ReadSyscallStringArgs(
		req.Pid,
		[]memParserDataElem{{attr.license, bpfLicenseMaxLen, nil}},
	)
	if err != nil || len(license) == 0 || license[0] != bpfDeviceLicense {
		logrus.Debugf("bpf prog load deny: unexpected license (pid %d, err %v, license %q)",
			req.Pid, err, strings.Join(license, ""))
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}

	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Type:         ebpf.CGroupDevice,
		Instructions: insts,
		License:      bpfDeviceLicense,
	})
	if err != nil {
		logrus.Debugf("bpf prog load deny: load failed (pid %d, err %v)", req.Pid, err)
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}

	tgid, err := tgidFromPid(req.Pid)
	if err != nil {
		_ = prog.Close()
		logrus.Debugf("bpf prog load deny: tgid lookup failed (pid %d, err %v)", req.Pid, err)
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}

	remoteFd, err := seccompAddFd(int32(fd), req.ID, int32(prog.FD()))
	if err != nil {
		_ = prog.Close()
		logrus.Debugf("bpf prog load deny: addfd failed (pid %d, err %v)", req.Pid, err)
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}

	t.registerBpfProgram(tgid, remoteFd, prog)

	return t.createSuccessResponseWithRetValue(req.ID, uint64(remoteFd)), nil
}

func (t *syscallTracer) processBpfProgAttach(
	req *sysRequest,
	fd int32,
	attrAddr uint64,
	attrSize uint32) (*sysResponse, error) {

	_ = fd

	if attrSize < bpfProgAttachAttrSize {
		logrus.Debugf("bpf attach deny: attr too small (pid %d, size %d)", req.Pid, attrSize)
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}

	attrBytes, err := t.memParser.ReadSyscallBytesArgs(
		req.Pid,
		[]memParserDataElem{{attrAddr, bpfProgAttachAttrSize, nil}},
	)
	if err != nil || len(attrBytes) == 0 {
		logrus.Debugf("bpf attach deny: read attr failed (pid %d, err %v)", req.Pid, err)
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}

	attr, err := parseBpfProgAttachAttr([]byte(attrBytes[0]))
	if err != nil {
		logrus.Debugf("bpf attach deny: parse attr failed (pid %d, err %v)", req.Pid, err)
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}

	if attr.attachType != unix.BPF_CGROUP_DEVICE {
		logrus.Debugf("bpf attach deny: unexpected attach type %d (pid %d)", attr.attachType, req.Pid)
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}

	if attr.replaceFd != 0 {
		logrus.Debugf("bpf attach deny: replace fd not allowed (pid %d, fd %d)", req.Pid, attr.replaceFd)
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}

	if attr.attachFlags != 0 && attr.attachFlags != unix.BPF_F_ALLOW_MULTI {
		logrus.Debugf("bpf attach deny: unexpected flags 0x%x (pid %d)", attr.attachFlags, req.Pid)
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}

	tgid, err := tgidFromPid(req.Pid)
	if err != nil {
		logrus.Debugf("bpf attach deny: tgid lookup failed (pid %d, err %v)", req.Pid, err)
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}

	handle, ok := t.lookupBpfProgram(tgid, int32(attr.attachBpfFd))
	if !ok {
		logrus.Debugf("bpf attach deny: unknown program fd %d (pid %d)", attr.attachBpfFd, req.Pid)
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}

	cgroupPath, err := cgroup2PathForPid(req.Pid)
	if err != nil {
		logrus.Debugf("bpf attach deny: cgroup lookup failed (pid %d, err %v)", req.Pid, err)
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}

	if err := attachCgroupDeviceProgram(handle.prog, cgroupPath, attr.attachFlags); err != nil {
		logrus.Debugf("bpf attach deny: attach failed (pid %d, err %v)", req.Pid, err)
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}

	t.setBpfProgramCgroupPath(tgid, int32(attr.attachBpfFd), cgroupPath)

	return t.createSuccessResponse(req.ID), nil
}

func (t *syscallTracer) processBpfProgDetach(
	req *sysRequest,
	fd int32,
	attrAddr uint64,
	attrSize uint32) (*sysResponse, error) {

	_ = fd

	if attrSize < bpfProgDetachAttrSize {
		logrus.Debugf("bpf detach deny: attr too small (pid %d, size %d)", req.Pid, attrSize)
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}

	attrBytes, err := t.memParser.ReadSyscallBytesArgs(
		req.Pid,
		[]memParserDataElem{{attrAddr, bpfProgDetachAttrSize, nil}},
	)
	if err != nil || len(attrBytes) == 0 {
		logrus.Debugf("bpf detach deny: read attr failed (pid %d, err %v)", req.Pid, err)
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}

	attr, err := parseBpfProgDetachAttr([]byte(attrBytes[0]))
	if err != nil {
		logrus.Debugf("bpf detach deny: parse attr failed (pid %d, err %v)", req.Pid, err)
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}

	if attr.attachType != unix.BPF_CGROUP_DEVICE {
		logrus.Debugf("bpf detach deny: unexpected attach type %d (pid %d)", attr.attachType, req.Pid)
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}

	tgid, err := tgidFromPid(req.Pid)
	if err != nil {
		logrus.Debugf("bpf detach deny: tgid lookup failed (pid %d, err %v)", req.Pid, err)
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}

	handle, ok := t.lookupBpfProgram(tgid, int32(attr.attachBpfFd))
	if !ok {
		logrus.Debugf("bpf detach deny: unknown program fd %d (pid %d)", attr.attachBpfFd, req.Pid)
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}

	cgroupPath := handle.cgroupPath
	if cgroupPath == "" {
		var err error
		cgroupPath, err = cgroup2PathForPid(req.Pid)
		if err != nil {
			logrus.Debugf("bpf detach deny: cgroup lookup failed (pid %d, err %v)", req.Pid, err)
			return t.createErrorResponse(req.ID, syscall.EPERM), nil
		}
	}

	if err := detachCgroupDeviceProgram(handle.prog, cgroupPath); err != nil {
		logrus.Debugf("bpf detach deny: detach failed (pid %d, err %v)", req.Pid, err)
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}

	t.removeBpfProgram(tgid, int32(attr.attachBpfFd))
	_ = handle.prog.Close()

	return t.createSuccessResponse(req.ID), nil
}

func parseBpfProgLoadAttr(data []byte) (bpfProgLoadAttr, error) {
	if len(data) < bpfProgLoadAttrSize {
		return bpfProgLoadAttr{}, fmt.Errorf("short bpf attr")
	}
	return bpfProgLoadAttr{
		progType:           nativeEndian.Uint32(data[0:4]),
		insnCnt:            nativeEndian.Uint32(data[4:8]),
		insns:              nativeEndian.Uint64(data[8:16]),
		license:            nativeEndian.Uint64(data[16:24]),
		logLevel:           nativeEndian.Uint32(data[24:28]),
		logSize:            nativeEndian.Uint32(data[28:32]),
		logBuf:             nativeEndian.Uint64(data[32:40]),
		kernVersion:        nativeEndian.Uint32(data[40:44]),
		progFlags:          nativeEndian.Uint32(data[44:48]),
		progIfIndex:        nativeEndian.Uint32(data[64:68]),
		expectedAttachType: nativeEndian.Uint32(data[68:72]),
	}, nil
}

func parseBpfProgAttachAttr(data []byte) (bpfProgAttachAttr, error) {
	if len(data) < bpfProgAttachAttrSize {
		return bpfProgAttachAttr{}, fmt.Errorf("short bpf attach attr")
	}
	return bpfProgAttachAttr{
		targetFd:    nativeEndian.Uint32(data[0:4]),
		attachBpfFd: nativeEndian.Uint32(data[4:8]),
		attachType:  nativeEndian.Uint32(data[8:12]),
		attachFlags: nativeEndian.Uint32(data[12:16]),
		replaceFd:   nativeEndian.Uint32(data[16:20]),
	}, nil
}

func parseBpfProgDetachAttr(data []byte) (bpfProgDetachAttr, error) {
	if len(data) < bpfProgDetachAttrSize {
		return bpfProgDetachAttr{}, fmt.Errorf("short bpf detach attr")
	}
	return bpfProgDetachAttr{
		targetFd:    nativeEndian.Uint32(data[0:4]),
		attachBpfFd: nativeEndian.Uint32(data[4:8]),
		attachType:  nativeEndian.Uint32(data[8:12]),
	}, nil
}

func allowAllDeviceFilterProgram() (asm.Instructions, []byte, error) {
	bpfAllowAllOnce.Do(func() {
		bpfAllowAllInsts = asm.Instructions{
			asm.LoadMem(asm.R2, asm.R1, 0, asm.Half),
			asm.LoadMem(asm.R3, asm.R1, 0, asm.Word),
			asm.RSh.Imm32(asm.R3, 16),
			asm.LoadMem(asm.R4, asm.R1, 4, asm.Word),
			asm.LoadMem(asm.R5, asm.R1, 8, asm.Word),
			asm.Mov.Imm32(asm.R0, 1),
			asm.Return(),
		}

		var buf bytes.Buffer
		if err := bpfAllowAllInsts.Marshal(&buf, nativeEndian); err != nil {
			bpfAllowAllErr = err
			return
		}
		bpfAllowAllBytes = buf.Bytes()
	})

	return bpfAllowAllInsts, bpfAllowAllBytes, bpfAllowAllErr
}

func attachCgroupDeviceProgram(prog *ebpf.Program, cgroupPath string, flags uint32) error {
	dirFD, err := unix.Open(cgroupPath, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	defer unix.Close(dirFD)

	return link.RawAttachProgram(link.RawAttachProgramOptions{
		Target:  dirFD,
		Program: prog,
		Attach:  ebpf.AttachCGroupDevice,
		Flags:   flags,
	})
}

func detachCgroupDeviceProgram(prog *ebpf.Program, cgroupPath string) error {
	dirFD, err := unix.Open(cgroupPath, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	defer unix.Close(dirFD)

	return link.RawDetachProgram(link.RawDetachProgramOptions{
		Target:  dirFD,
		Program: prog,
		Attach:  ebpf.AttachCGroupDevice,
	})
}

func cgroup2PathForPid(pid uint32) (string, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return "", err
	}

	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		if parts[0] != "0" || parts[1] != "" {
			continue
		}
		relPath := strings.TrimPrefix(parts[2], "/")
		return filepath.Clean(filepath.Join("/sys/fs/cgroup", relPath)), nil
	}
	if err := scanner.Err(); err != nil {
		return "", err
	}
	return "", fmt.Errorf("cgroup v2 entry not found for pid %d", pid)
}

func tgidFromPid(pid uint32) (uint32, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0, err
	}

	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "Tgid:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return 0, fmt.Errorf("invalid Tgid field")
		}
		val, err := strconv.ParseUint(fields[1], 10, 32)
		if err != nil {
			return 0, err
		}
		return uint32(val), nil
	}
	if err := scanner.Err(); err != nil {
		return 0, err
	}
	return 0, fmt.Errorf("Tgid not found for pid %d", pid)
}

func (t *syscallTracer) registerBpfProgram(tgid uint32, fd int32, prog *ebpf.Program) {
	t.bpfProgramsMu.Lock()
	defer t.bpfProgramsMu.Unlock()
	t.bpfPrograms[bpfProgramKey{tgid: tgid, fd: fd}] = &bpfProgramHandle{prog: prog}
}

func (t *syscallTracer) lookupBpfProgram(tgid uint32, fd int32) (*bpfProgramHandle, bool) {
	t.bpfProgramsMu.Lock()
	defer t.bpfProgramsMu.Unlock()
	handle, ok := t.bpfPrograms[bpfProgramKey{tgid: tgid, fd: fd}]
	return handle, ok
}

func (t *syscallTracer) setBpfProgramCgroupPath(tgid uint32, fd int32, path string) {
	t.bpfProgramsMu.Lock()
	defer t.bpfProgramsMu.Unlock()
	if handle, ok := t.bpfPrograms[bpfProgramKey{tgid: tgid, fd: fd}]; ok {
		handle.cgroupPath = path
	}
}

func (t *syscallTracer) removeBpfProgram(tgid uint32, fd int32) {
	t.bpfProgramsMu.Lock()
	defer t.bpfProgramsMu.Unlock()
	delete(t.bpfPrograms, bpfProgramKey{tgid: tgid, fd: fd})
}

func (t *syscallTracer) cleanupBpfProgramsForPid(pid uint32) {
	tgid, err := tgidFromPid(pid)
	if err != nil {
		tgid = pid
	}
	t.cleanupBpfProgramsForTgid(tgid)
}

func (t *syscallTracer) cleanupBpfProgramsForTgid(tgid uint32) {
	var handles []*bpfProgramHandle

	t.bpfProgramsMu.Lock()
	for key, handle := range t.bpfPrograms {
		if key.tgid != tgid {
			continue
		}
		delete(t.bpfPrograms, key)
		handles = append(handles, handle)
	}
	t.bpfProgramsMu.Unlock()

	for _, handle := range handles {
		if handle == nil || handle.prog == nil {
			continue
		}
		if handle.cgroupPath != "" {
			if err := detachCgroupDeviceProgram(handle.prog, handle.cgroupPath); err != nil {
				logrus.Debugf("bpf cleanup detach failed (tgid %d, err %v)", tgid, err)
			}
		}
		_ = handle.prog.Close()
	}
}

func seccompAddFd(seccompFd int32, reqID uint64, srcfd int32) (int32, error) {
	addfd := seccompNotifAddfd{
		id:         reqID,
		flags:      uint32(C.sysbox_seccomp_addfd_flag_send),
		srcfd:      uint32(srcfd),
		newfd:      0,
		newfdFlags: 0,
	}
	ret, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		uintptr(seccompFd),
		uintptr(C.sysbox_seccomp_ioctl_notif_addfd),
		uintptr(unsafe.Pointer(&addfd)),
	)
	if errno != 0 {
		return -1, errno
	}
	return int32(ret), nil
}
