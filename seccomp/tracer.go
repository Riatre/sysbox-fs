//
// Copyright 2019-2022 Nestybox, Inc.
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

import (
	"C"
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"github.com/nestybox/sysbox-fs/domain"
	unixIpc "github.com/nestybox/sysbox-ipc/unix"
	"github.com/nestybox/sysbox-libs/formatter"
	linuxUtils "github.com/nestybox/sysbox-libs/linuxUtils"
	libpidfd "github.com/nestybox/sysbox-libs/pidfd"
	"github.com/opencontainers/runc/libcontainer/cgroups"
	libseccomp "github.com/seccomp/libseccomp-golang"
	"golang.org/x/sys/unix"

	"github.com/sirupsen/logrus"
)

const seccompTracerSockAddr = "/run/sysbox/sysfs-seccomp.sock"

// libseccomp req/resp aliases.
type sysRequest = libseccomp.ScmpNotifReq
type sysResponse = libseccomp.ScmpNotifResp

// Slice of supported syscalls to monitor.
var monitoredSyscalls = []string{
	"mount",
	"umount2",
	"reboot",
	"swapon",
	"swapoff",
	"sched_getaffinity",
	"chown",
	"fchown",
	"fchownat",
	"setxattr",
	"lsetxattr",
	"fsetxattr",
	"getxattr",
	"lgetxattr",
	"fgetxattr",
	"removexattr",
	"lremovexattr",
	"fremovexattr",
	"listxattr",
	"llistxattr",
	"flistxattr",
	"openat2",
}

// Seccomp's syscall-monitoring/trapping service struct. External packages
// will solely rely on this struct for their syscall-monitoring demands.
type SyscallMonitorService struct {
	nss                    domain.NSenterServiceIface        // for nsenter functionality requirements
	css                    domain.ContainerStateServiceIface // for container-state interactions
	prs                    domain.ProcessServiceIface        // for process class interactions
	mts                    domain.MountServiceIface          // for mount-services purposes
	allowImmutableRemounts bool                              // allow immutable mounts to be remounted
	allowImmutableUnmounts bool                              // allow immutable mounts to be unmounted
	closeSeccompOnContExit bool                              // close seccomp fds on container exit, not on process exit
	tracer                 *syscallTracer                    // pointer to actual syscall-tracer instance
}

func NewSyscallMonitorService() *SyscallMonitorService {
	return &SyscallMonitorService{}
}

func (scs *SyscallMonitorService) Setup(
	nss domain.NSenterServiceIface,
	css domain.ContainerStateServiceIface,
	prs domain.ProcessServiceIface,
	mts domain.MountServiceIface,
	allowImmutableRemounts bool,
	allowImmutableUnmounts bool,
	seccompFdReleasePolicy string) {

	scs.nss = nss
	scs.css = css
	scs.prs = prs
	scs.mts = mts
	scs.allowImmutableRemounts = allowImmutableRemounts
	scs.allowImmutableUnmounts = allowImmutableUnmounts

	if seccompFdReleasePolicy == "cont-exit" {
		scs.closeSeccompOnContExit = true
	}

	// Allocate a new syscall-tracer.
	scs.tracer = newSyscallTracer(scs)

	// Initialize and launch the syscall-tracer.
	if err := scs.tracer.start(); err != nil {
		logrus.Fatalf("syscallMonitorService initialization error (%v). Exiting ...",
			err)
	}
}

type seccompArchSyscallPair struct {
	archId    libseccomp.ScmpArch
	syscallId libseccomp.ScmpSyscall
}

// SeccompSession holds state associated to every seccomp tracee session.
type seccompSession struct {
	pid    uint32 // pid of the tracee process
	fd     int32  // tracee's seccomp-fd to allow kernel interaction
	pidfd  int32  // fd associated to tracee's pid to influence poll() cycle
	cntrId string // container(id) on which each seccomp session lives
}

// Seccomp's syscall-monitor/tracer.
type syscallTracer struct {
	srv                *unixIpc.Server                   // unix server listening to seccomp-notifs
	pollsrv            *unixIpc.PollServer               // unix pollserver for non-blocking i/o on seccomp-fd
	syscalls           map[seccompArchSyscallPair]string // hashmap of supported syscalls, indexed by seccomp architecture and syscall id
	memParser          memParser                         // memParser to utilize for tracee interactions
	seccompSessionCMap map[string][]seccompSession       // tracks all seccomp sessions associated with a given container
	pidToContMap       map[uint32]string                 // maps pid -> container id
	seccompSessionMu   sync.RWMutex                      // seccomp session table lock
	seccompUnusedNotif bool                              // seccomp-fd unused notification feature supported by kernel
	seccompNotifPidTrk *seccompNotifPidTracker           // Ensures seccomp notifs for the same pid are processed sequentially (not in parallel).
	service            *SyscallMonitorService            // backpointer to syscall-monitor service
}

func getSupportedCompatibleSyscalls(nativeArchId libseccomp.ScmpArch) map[libseccomp.ScmpArch][]string {
	switch nativeArchId {
	case libseccomp.ArchAMD64:
		return map[libseccomp.ScmpArch][]string{
			libseccomp.ArchAMD64: monitoredSyscalls,
			// TODO: Add x86 specific syscalls such as chown32
			libseccomp.ArchX86: monitoredSyscalls,
		}
	default:
		return map[libseccomp.ScmpArch][]string{
			nativeArchId: monitoredSyscalls,
		}
	}
}

// syscallTracer constructor.
func newSyscallTracer(sms *SyscallMonitorService) *syscallTracer {

	tracer := &syscallTracer{
		service:  sms,
		syscalls: make(map[seccompArchSyscallPair]string),
	}

	if sms.closeSeccompOnContExit {
		tracer.seccompSessionCMap = make(map[string][]seccompSession)
		tracer.pidToContMap = make(map[uint32]string)
	}

	// Populate hashmap of supported syscalls to monitor.
	nativeArchId, err := libseccomp.GetNativeArch()
	if err != nil {
		logrus.Warnf("Seccomp-tracer initialization error: Error obtaining native architecture")
		return nil
	}

	for archId, syscalls := range getSupportedCompatibleSyscalls(nativeArchId) {
		for _, syscall := range syscalls {
			syscallId, err := libseccomp.GetSyscallFromNameByArch(syscall, archId)
			if err != nil {
				logrus.Warnf("Seccomp-tracer initialization error: unknown syscall (%v, %v).",
					archId, syscall)
				return nil
			}
			tracer.syscalls[seccompArchSyscallPair{archId, syscallId}] = syscall
		}
	}

	// Elect the memParser to utilize based on the availability of process_vm_readv()
	// syscall.
	_, err = unix.ProcessVMReadv(int(1), nil, nil, 0)
	if err == syscall.ENOSYS {
		tracer.memParser = &memParserProcfs{}
		logrus.Info("Procfs memParser elected")
	} else {
		tracer.memParser = &memParserIOvec{}
		logrus.Info("IOvec memParser elected")
	}

	// Seccomp-fd's unused notification feature is provided by kernel starting with v5.8.
	cmp, err := linuxUtils.KernelCurrentVersionCmp(5, 8)
	if err != nil {
		logrus.Warnf("Seccomp-tracer initialization error: unable to parse kernel string (%v).",
			err)
		return nil
	}
	if cmp >= 0 {
		tracer.seccompUnusedNotif = true
	}

	tracer.seccompNotifPidTrk = newSeccompNotifPidTracker()

	return tracer
}

// Start syscall tracer.
func (t *syscallTracer) start() error {

	// Enforce proper support of seccomp-monitoring capabilities by the existing
	// kernel; bail otherwise.
	api, err := libseccomp.GetAPI()
	if err != nil {
		logrus.Errorf("Error while obtaining seccomp API level (%v).", err)
		return err
	} else if api < 5 {
		logrus.Errorf("Error: need seccomp API level >= 5; it's currently %d", api)
		return fmt.Errorf("Error: unsupported kernel")
	}

	// Launch a new server to listen to seccomp-tracer's socket. Incoming messages
	// will be handled through a separated / dedicated goroutine.
	srv, err := unixIpc.NewServer(seccompTracerSockAddr, t.connHandler)
	if err != nil {
		logrus.Errorf("Unable to initialize seccomp-tracer server")
		return err
	}
	t.srv = srv

	return nil
}

func (t *syscallTracer) seccompSessionAdd(s seccompSession) {

	t.seccompSessionMu.Lock()

	if t.service.closeSeccompOnContExit {

		// Return if seccomp session's pid is already registered.
		if _, ok := t.pidToContMap[s.pid]; ok {
			t.seccompSessionMu.Unlock()
			return
		}

		// Collect seccomp fds associated with container so we can
		// release them together when the container dies.
		t.pidToContMap[s.pid] = s.cntrId
		sessions, ok := t.seccompSessionCMap[s.cntrId]
		if ok {
			sessions = append(sessions, s)
			t.seccompSessionCMap[s.cntrId] = sessions
		} else {
			t.seccompSessionCMap[s.cntrId] = []seccompSession{s}
		}
	}

	t.seccompSessionMu.Unlock()

	logrus.Debugf("Created seccomp-tracee session for fd %d, pid %d, cntr-id %s",
		s.fd, s.pid, s.cntrId)
}

func (t *syscallTracer) seccompSessionDelete(s seccompSession) {
	var closeFds []int32

	t.seccompSessionMu.Lock()

	if t.service.closeSeccompOnContExit {
		var cntrInitPid uint32

		cntr := t.service.css.ContainerLookupById(s.cntrId)
		if cntr != nil {
			cntrInitPid = cntr.InitPid()
		}

		// If the container is no longer there, or the pid being deleted is the
		// container's init pid, we close all seccomp sessions for that container.
		if cntr == nil || s.pid == cntrInitPid {
			sessions := t.seccompSessionCMap[s.cntrId]
			for _, s := range sessions {
				closeFds = append(closeFds, s.fd)
			}
			delete(t.seccompSessionCMap, s.cntrId)
		}

		delete(t.pidToContMap, s.pid)

	} else {
		closeFds = []int32{s.fd}

		// pidfd = 0 implies we are not using pidfd to track the release of the seccomp-fd.
		if s.pidfd != 0 {
			closeFds = append(closeFds, s.pidfd)
		}
	}

	t.seccompSessionMu.Unlock()

	if len(closeFds) > 0 {
		for _, fd := range closeFds {
			// We are finally ready to close the seccomp-fd.
			if err := unix.Close(int(fd)); err != nil {
				logrus.Errorf("Failed to close seccomp fd %v for pid %d: %v",
					s.fd, s.pid, err)
			}
		}

		logrus.Debugf("Removed session for seccomp-tracee for pid %d, fd(s) %v",
			s.pid, closeFds)
	}
}

func (t *syscallTracer) seccompSessionPidfd(
	pid int32,
	cntrID string,
	fd int32) libpidfd.PidFd {

	var (
		pidfd libpidfd.PidFd
		err   error
	)

	// In scenarios lacking seccomp's unused-filter notifications, we rely on pidfd
	// constructs to help us identify the precise time at which we must stop polling
	// over seccomp-fds. Within these scenarios we handle the two following cases
	// separately attending to the value of the '--seccomp-fd-release' cli knob:
	//
	// 1) 'Cntr-Exit': In this scenario, all the seccomp sessions make use of the
	// same pidfd: the one associated with the container's initPid. By doing this
	// we ensure that all seccomp sessions are kept alive until the container's
	// initPid dies.
	//
	// 2) 'Proc-Exit' (default): In this case we want to associate the live-span of
	// the seccomp-fd polling session with the one of the user-process that exec()
	// into the container's namespaces (e.g., docker exec <cntr>). For this purpose
	// we obtain a pidfd associated to the user-process pid.
	if !t.seccompUnusedNotif {
		if t.service.closeSeccompOnContExit {
			cntr := t.service.css.ContainerLookupById(cntrID)
			if cntr == nil {
				logrus.Errorf("Unexpected error during cntr.Lookup(%s) execution on fd %d, pid %d",
					cntrID, fd, pid)
				return 0
			}
			pidfd = cntr.InitPidFd()

		} else {
			pidfd, err = libpidfd.Open(int(pid), 0)
			if err != nil {
				logrus.Errorf("Unexpected error during pidfd.Open() execution (%v) on fd %d, pid %d",
					err, fd, pid)
				return 0
			}
		}
	}

	return pidfd
}

// Tracer's connection-handler method. Executed within a dedicated goroutine (one
// per connection).
func (t *syscallTracer) connHandler(c *net.UnixConn) {

	// Obtain seccomp-notification's file-descriptor and associated context.
	pid, cntrID, fd, err := unixIpc.RecvSeccompInitMsg(c)
	if err != nil {
		return
	}

	// Send Ack message back to sysbox-runc.
	if err = unixIpc.SendSeccompInitAckMsg(c); err != nil {
		return
	}

	// If needed, obtain pidfd associated to this seccomp-bfd session.
	pidfd := t.seccompSessionPidfd(pid, cntrID, fd)

	// Register the new seccomp-fd session.
	session := seccompSession{uint32(pid), fd, int32(pidfd), cntrID}
	t.seccompSessionAdd(session)

	for {
		var fds []unix.PollFd

		if t.seccompUnusedNotif {
			fds = []unix.PollFd{
				{int32(fd), unix.POLLIN, 0},
			}
		} else {
			fds = []unix.PollFd{
				{int32(fd), unix.POLLIN, 0},
				{int32(pidfd), unix.POLLIN, 0},
			}
		}

		// Poll the obtained seccomp-fd for incoming syscalls.
		_, err := unix.Poll(fds, -1)
		if err != nil {
			// As per signal(7), poll() syscall isn't restartable by kernel, so we must
			// manually handle its potential interruption.
			if err == syscall.EINTR {
				logrus.Debugf("EINTR error during Poll() execution (%v) on fd %d, pid %d, cntr %s",
					err, fd, pid, formatter.ContainerID{cntrID})
				continue
			}

			logrus.Debugf("Error during Poll() execution (%v) on fd %d, pid %d, cntr %s",
				err, fd, pid, formatter.ContainerID{cntrID})
			break
		}

		// As per pidfd_open(2), a pidfd becomes readable when its associated pid
		// terminates. Exit the polling loop when this occurs.
		if !t.seccompUnusedNotif && fds[1].Revents == unix.POLLIN {
			logrus.Debugf("POLLIN event received on pidfd %d, pid %d, cntr %s",
				pidfd, pid, formatter.ContainerID{cntrID})
			break
		}

		// Exit the polling loop whenever the received event on the seccomp-fd is not
		// the expected one.
		if fds[0].Revents != unix.POLLIN {
			logrus.Debugf("Non-POLLIN event received on fd %d, pid %d, cntr %s",
				fd, pid, formatter.ContainerID{cntrID})
			break
		}

		// Retrieves seccomp-notification message. Notice that we will not 'break'
		// upon error detection as libseccomp/kernel could return non-fatal errors
		// (i.e., ENOENT) to alert of a problem with a specific notification.
		req, err := libseccomp.NotifReceive(libseccomp.ScmpFd(fd))
		if err != nil {
			logrus.Infof("Unexpected error during NotifReceive() execution (%v) on fd %d, pid %d, cntr %s",
				err, fd, pid, formatter.ContainerID{cntrID})
			continue
		}

		// Process the incoming syscall and obtain response for seccomp-tracee.
		go t.process(req, fd, cntrID)
	}

	t.seccompSessionDelete(session)

	c.Close()
}

func (t *syscallTracer) process(
	req *sysRequest,
	fd int32,
	cntrID string) {

	// This ensures that for a given pid, we only process one syscall at a time.
	// Syscalls for different pids are processed in parallel.
	t.seccompNotifPidTrk.Lock(req.Pid)
	defer t.seccompNotifPidTrk.Unlock(req.Pid)

	// Process the incoming syscall and obtain response for seccomp-tracee.
	resp, err := t.processSyscall(req, fd, cntrID)
	if err != nil {
		return
	}

	// Responds to a previously received seccomp-notification.
	_ = libseccomp.NotifRespond(libseccomp.ScmpFd(fd), resp)
}

// Syscall processing entrypoint. Returns the response to be delivered to the
// process (seccomp-tracee) generating the syscall.
func (t *syscallTracer) processSyscall(
	req *sysRequest,
	fd int32,
	cntrID string) (*sysResponse, error) {

	var (
		resp *sysResponse
		err  error
	)

	// Obtain container associated to the received containerId value.
	cntr := t.service.css.ContainerLookupById(cntrID)
	if cntr == nil {
		logrus.Warnf("Received seccompNotifMsg generated by unknown container: %s",
			formatter.ContainerID{cntrID})
		return t.createErrorResponse(req.ID, syscall.Errno(syscall.EPERM)), nil
	}

	archId := req.Data.Arch
	syscallId := req.Data.Syscall
	syscallName := t.syscalls[seccompArchSyscallPair{archId, syscallId}]

	switch syscallName {
	case "mount":
		resp, err = t.processMount(req, fd, cntr)

	case "umount2":
		resp, err = t.processUmount(req, fd, cntr)

	case "reboot":
		resp, err = t.processReboot(req, fd, cntr)

	case "swapon":
		resp, err = t.processSwapon(req, fd, cntr)

	case "swapoff":
		resp, err = t.processSwapoff(req, fd, cntr)

	case "sched_getaffinity":
		resp, err = t.processSchedGetaffinity(req, fd, cntr)

	case "chown":
		resp, err = t.processChown(req, fd, cntr)

	case "fchown":
		resp, err = t.processFchown(req, fd, cntr)

	case "fchownat":
		resp, err = t.processFchownat(req, fd, cntr)

	case "setxattr", "lsetxattr":
		resp, err = t.processSetxattr(req, fd, cntr, syscallName)

	case "fsetxattr":
		resp, err = t.processFsetxattr(req, fd, cntr)

	case "getxattr", "lgetxattr":
		resp, err = t.processGetxattr(req, fd, cntr, syscallName)

	case "fgetxattr":
		resp, err = t.processFgetxattr(req, fd, cntr)

	case "removexattr", "lremovexattr":
		resp, err = t.processRemovexattr(req, fd, cntr, syscallName)

	case "fremovexattr":
		resp, err = t.processFremovexattr(req, fd, cntr)

	case "listxattr", "llistxattr":
		resp, err = t.processListxattr(req, fd, cntr, syscallName)

	case "flistxattr":
		resp, err = t.processFlistxattr(req, fd, cntr)

	case "openat2":
		resp, err = t.processOpenat2(req, fd, cntr)

	default:
		logrus.Warnf("Unsupported syscall notification received (%v) on fd %d, pid %d, cntr %s",
			syscallId, fd, req.Pid, formatter.ContainerID{cntrID})
		return t.createErrorResponse(req.ID, syscall.EINVAL), nil
	}

	// If an 'infrastructure' error is encountered during syscall processing,
	// then return a common error back to tracee process. By 'infrastructure'
	// errors we are referring to problems beyond the end-user realm: EPERM
	// error during Open() doesn't qualify, whereas 'nsenter' operational
	// errors or inexistent "/proc/pid/mem" does.
	if err != nil {
		logrus.Warnf("Error during syscall %v processing on fd %d, pid %d, req Id %d, cntr %s (%v)",
			syscallName, fd, req.Pid, req.ID, formatter.ContainerID{cntrID}, err)
		return t.createErrorResponse(req.ID, syscall.EINVAL), nil
	}

	// TOCTOU check.
	if err := libseccomp.NotifIDValid(libseccomp.ScmpFd(fd), req.ID); err != nil {
		logrus.Debugf("TOCTOU check failed on fd %d pid %d cntr %s: req.ID %d is no longer valid (%s)",
			fd, req.Pid, formatter.ContainerID{cntrID}, req.ID, err)
		return t.createErrorResponse(req.ID, err), fmt.Errorf("TOCTOU error")
	}

	return resp, nil
}

func (t *syscallTracer) processMount(
	req *sysRequest,
	fd int32,
	cntr domain.ContainerIface) (*sysResponse, error) {

	logrus.Debugf("Received mount syscall from pid %d", req.Pid)

	// Extract the "path", "name", "fstype" and "data" syscall attributes.
	// Note: even though "data" is defined as a "void *" in the mount(2), we
	// assume it's a string because the mount syscall does not specify its
	// length.
	parsedArgs, err := t.memParser.ReadSyscallStringArgs(
		req.Pid,
		[]memParserDataElem{
			{req.Data.Args[0], unix.PathMax, nil},
			{req.Data.Args[1], unix.PathMax, nil},
			{req.Data.Args[2], unix.PathMax, nil},
			{req.Data.Args[4], unix.PathMax, nil},
		},
	)
	if err != nil {
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}
	source := parsedArgs[0]
	target := parsedArgs[1]
	fstype := parsedArgs[2]
	data := parsedArgs[3]

	mount := &mountSyscallInfo{
		syscallCtx: syscallCtx{
			syscallNum: int32(req.Data.Syscall),
			reqId:      req.ID,
			pid:        req.Pid,
			cntr:       cntr,
			tracer:     t,
		},
		MountSyscallPayload: &domain.MountSyscallPayload{
			domain.NSenterMsgHeader{},
			domain.Mount{
				Source: source,
				Target: target,
				FsType: fstype,
				Data:   data,
				Flags:  req.Data.Args[3],
			},
		},
	}

	// cap_sys_admin capability is required for mount operations.
	process := t.service.prs.ProcessCreate(req.Pid, 0, 0)
	if !process.IsSysAdminCapabilitySet() {
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}

	mount.Source, err = process.ResolveProcSelf(mount.Source)
	if err != nil {
		return t.createErrorResponse(req.ID, syscall.EACCES), nil
	}

	mount.Target, err = process.ResolveProcSelf(mount.Target)
	if err != nil {
		return t.createErrorResponse(req.ID, syscall.EACCES), nil
	}

	// Verify the process has the proper rights to access the target and
	// update it in case it requires path resolution.
	mount.Target, err = process.PathAccess(mount.Target, 0, true)
	if err != nil {
		return t.createErrorResponse(req.ID, err), nil
	}

	// Collect process attributes required for mount execution.
	mount.uid = process.Uid()
	mount.gid = process.Gid()
	mount.cwd = process.Cwd()
	mount.root = process.Root()
	mount.processInfo = process

	logrus.Debug(mount)

	// To simplify mount processing logic, convert to absolute path if dealing
	// with a relative path request.
	if !filepath.IsAbs(mount.Target) {
		mount.Target = filepath.Join(mount.cwd, mount.Target)
	}

	// Process mount syscall.
	return mount.process()
}

func (t *syscallTracer) processUmount(
	req *sysRequest,
	fd int32,
	cntr domain.ContainerIface) (*sysResponse, error) {

	logrus.Debugf("Received umount syscall from pid %d", req.Pid)

	// Extract "target" syscall attribute.
	parsedArgs, err := t.memParser.ReadSyscallStringArgs(
		req.Pid,
		[]memParserDataElem{{req.Data.Args[0], unix.PathMax, nil}},
	)
	if err != nil {
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}
	target := parsedArgs[0]

	umount := &umountSyscallInfo{
		syscallCtx: syscallCtx{
			syscallNum: int32(req.Data.Syscall),
			reqId:      req.ID,
			pid:        req.Pid,
			cntr:       cntr,
			tracer:     t,
		},
		UmountSyscallPayload: &domain.UmountSyscallPayload{
			domain.NSenterMsgHeader{},
			domain.Mount{
				Target: target,
				Flags:  req.Data.Args[1],
			},
		},
	}

	// As per man's capabilities(7), cap_sys_admin capability is required for
	// umount operations. Otherwise, return here and let kernel handle the mount
	// instruction.
	process := t.service.prs.ProcessCreate(req.Pid, 0, 0)
	if !(process.IsSysAdminCapabilitySet()) {
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}

	umount.Target, err = process.ResolveProcSelf(umount.Target)
	if err != nil {
		return t.createErrorResponse(req.ID, syscall.EACCES), nil
	}

	// Verify the process has the proper rights to access the target and
	// update it in case it requires path resolution.
	umount.Target, err = process.PathAccess(umount.Target, 0, true)
	if err != nil {
		if err == syscall.ENOENT {
			// XXX: in some cases PathAccess() will unexpectedly hit an ENOENT when
			// walking the path. We've seen this occur on user-created FUSE mounts
			// inside the container, where the path walk to the FUSE mountpoint
			// does not work unless we enter the container's user and mount
			// namespaces (see Sysbox issue 854). Since this never occurs for
			// sysbox-fs managed mounts, let the kernel handle the response (i.e.,
			// for user-created FUSE mounts, the kernel will do the proper path
			// walk within the required namespaces and allow or disallow the
			// unmount as appropriate).
			return t.createContinueResponse(req.ID), nil
		} else {
			return t.createErrorResponse(req.ID, err), nil
		}
	}

	// Collect process attributes required for umount execution.
	umount.uid = process.Uid()
	umount.gid = process.Gid()
	umount.cwd = process.Cwd()
	umount.root = process.Root()
	umount.processInfo = process

	logrus.Debug(umount)

	// To simplify umount processing logic, convert to absolute path if dealing
	// with a relative path request.
	if !filepath.IsAbs(umount.Target) {
		umount.Target = filepath.Join(umount.cwd, umount.Target)
	}

	// Process umount syscall.
	return umount.process()
}

func (t *syscallTracer) processChown(
	req *sysRequest,
	fd int32,
	cntr domain.ContainerIface) (*sysResponse, error) {

	// Extract "path" syscall attribute.
	parsedArgs, err := t.memParser.ReadSyscallStringArgs(
		req.Pid,
		[]memParserDataElem{{req.Data.Args[0], unix.PathMax, nil}},
	)
	if err != nil {
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}
	path := parsedArgs[0]

	uid := int64(req.Data.Args[1])
	gid := int64(req.Data.Args[2])

	chown := &chownSyscallInfo{
		syscallCtx: syscallCtx{
			syscallNum: int32(req.Data.Syscall),
			reqId:      req.ID,
			pid:        req.Pid,
			cntr:       cntr,
			tracer:     t,
		},
		path:     path,
		ownerUid: uid,
		ownerGid: gid,
	}

	return chown.processChown()
}

func (t *syscallTracer) processFchown(
	req *sysRequest,
	fd int32,
	cntr domain.ContainerIface) (*sysResponse, error) {

	// We trap fchown() for the same reason we trap chown() (see processChown()).

	pathFd := int32(req.Data.Args[0])
	uid := int64(req.Data.Args[1])
	gid := int64(req.Data.Args[2])

	chown := &chownSyscallInfo{
		syscallCtx: syscallCtx{
			syscallNum: int32(req.Data.Syscall),
			reqId:      req.ID,
			pid:        req.Pid,
			cntr:       cntr,
			tracer:     t,
		},
		pathFd:   pathFd,
		ownerUid: uid,
		ownerGid: gid,
	}

	return chown.processFchown()
}

func (t *syscallTracer) processFchownat(
	req *sysRequest,
	fd int32,
	cntr domain.ContainerIface) (*sysResponse, error) {

	// We trap fchownat() for the same reason we trap chown() (see processChown()).

	// Extract "path" syscall attribute.
	parsedArgs, err := t.memParser.ReadSyscallStringArgs(
		req.Pid,
		[]memParserDataElem{{req.Data.Args[1], unix.PathMax, nil}},
	)
	if err != nil {
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}
	path := parsedArgs[0]

	// Get the other args.
	dirFd := int32(req.Data.Args[0])
	uid := int64(req.Data.Args[2])
	gid := int64(req.Data.Args[3])
	flags := int(req.Data.Args[4])

	chown := &chownSyscallInfo{
		syscallCtx: syscallCtx{
			syscallNum: int32(req.Data.Syscall),
			reqId:      req.ID,
			pid:        req.Pid,
			cntr:       cntr,
			tracer:     t,
		},
		path:     path,
		ownerUid: uid,
		ownerGid: gid,
		dirFd:    dirFd,
		flags:    flags,
	}

	return chown.processFchownat()
}

func (t *syscallTracer) processSetxattr(
	req *sysRequest,
	fd int32,
	cntr domain.ContainerIface,
	syscallName string) (*sysResponse, error) {

	// Extract the "path" and "name" syscall attributes.
	parsedArgs, err := t.memParser.ReadSyscallStringArgs(
		req.Pid,
		[]memParserDataElem{
			{req.Data.Args[0], unix.PathMax, nil},
			{req.Data.Args[1], unix.PathMax, nil},
		},
	)
	if err != nil {
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}
	path := parsedArgs[0]
	name := parsedArgs[1]

	// Per setxattr(2):
	// Value is a "void *", not necessarily a string (i.e., it may not be null terminated).
	// The size of value (in bytes) is defined by the args[3] parameter.
	parsedArgs, err = t.memParser.ReadSyscallBytesArgs(
		req.Pid,
		[]memParserDataElem{{req.Data.Args[2], int(req.Data.Args[3]), nil}},
	)
	if err != nil {
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}
	val := parsedArgs[0]

	flags := int(req.Data.Args[4])

	si := &setxattrSyscallInfo{
		syscallCtx: syscallCtx{
			syscallNum:  int32(req.Data.Syscall),
			syscallName: syscallName,
			reqId:       req.ID,
			pid:         req.Pid,
			cntr:        cntr,
			tracer:      t,
		},
		path:  path,
		name:  name,
		val:   []byte(val),
		flags: flags,
	}

	return si.processSetxattr()
}

func (t *syscallTracer) processFsetxattr(
	req *sysRequest,
	fd int32,
	cntr domain.ContainerIface) (*sysResponse, error) {

	pathFd := int32(req.Data.Args[0])
	flags := int(req.Data.Args[4])

	// Extract "name" syscall attribute.
	parsedArgs, err := t.memParser.ReadSyscallStringArgs(
		req.Pid,
		[]memParserDataElem{{req.Data.Args[1], unix.PathMax, nil}},
	)
	if err != nil {
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}
	name := parsedArgs[0]

	// Per setxattr(2):
	// Value is a "void *", not necessarily a string (i.e., it may not be null terminated).
	// The size of value (in bytes) is defined by the args[3] parameter.
	parsedArgs, err = t.memParser.ReadSyscallBytesArgs(
		req.Pid,
		[]memParserDataElem{{req.Data.Args[2], int(req.Data.Args[3]), nil}},
	)
	if err != nil {
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}
	val := parsedArgs[0]

	si := &setxattrSyscallInfo{
		syscallCtx: syscallCtx{
			syscallNum: int32(req.Data.Syscall),
			reqId:      req.ID,
			pid:        req.Pid,
			cntr:       cntr,
			tracer:     t,
		},
		pathFd: pathFd,
		name:   name,
		val:    []byte(val),
		flags:  flags,
	}

	return si.processSetxattr()
}

func (t *syscallTracer) processGetxattr(
	req *sysRequest,
	fd int32,
	cntr domain.ContainerIface,
	syscallName string) (*sysResponse, error) {

	// Extract the "path" and "name" syscall attributes.
	parsedArgs, err := t.memParser.ReadSyscallStringArgs(
		req.Pid,
		[]memParserDataElem{
			{req.Data.Args[0], unix.PathMax, nil},
			{req.Data.Args[1], unix.NAME_MAX, nil},
		},
	)
	if err != nil {
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}
	path := parsedArgs[0]
	name := parsedArgs[1]

	// "addr" is the mem address where the syscall's result is stored; it's an
	// address in the virtual memory of the process that performed the syscall.
	// We will write the result there.
	addr := uint64(req.Data.Args[2])

	// "size" is the number of bytes in the buffer pointed to by "addr"; we must
	// never write more than this amount of bytes into that buffer. If set to 0
	// then getxattr will return the size of the extended attribute (and
	// not write into the buffer pointed to by "addr").
	size := uint64(req.Data.Args[3])

	si := &getxattrSyscallInfo{
		syscallCtx: syscallCtx{
			syscallNum:  int32(req.Data.Syscall),
			syscallName: syscallName,
			reqId:       req.ID,
			pid:         req.Pid,
			cntr:        cntr,
			tracer:      t,
		},
		path: path,
		name: name,
		addr: addr,
		size: size,
	}

	return si.processGetxattr()
}

func (t *syscallTracer) processFgetxattr(
	req *sysRequest,
	fd int32,
	cntr domain.ContainerIface) (*sysResponse, error) {

	pathFd := int32(req.Data.Args[0])

	// Extract "name" syscall attribute.
	parsedArgs, err := t.memParser.ReadSyscallStringArgs(
		req.Pid,
		[]memParserDataElem{{req.Data.Args[1], unix.PathMax, nil}},
	)
	if err != nil {
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}
	name := parsedArgs[0]

	// "addr" is the mem address where the syscall's result is stored; it's an
	// address in the virtual memory of the process that performed the syscall.
	// We will write the result there.
	addr := uint64(req.Data.Args[2])

	// "size" is the number of bytes in the buffer pointed to by "addr"; we must
	// never write more than this amount of bytes into that buffer. If set to 0
	// then getxattr will return the size of the extended attribute (and
	// not write into the buffer pointed to by "addr").
	size := uint64(req.Data.Args[3])

	si := &getxattrSyscallInfo{
		syscallCtx: syscallCtx{
			syscallNum: int32(req.Data.Syscall),
			reqId:      req.ID,
			pid:        req.Pid,
			cntr:       cntr,
			tracer:     t,
		},
		pathFd: pathFd,
		name:   name,
		addr:   addr,
		size:   size,
	}

	return si.processGetxattr()
}

func (t *syscallTracer) processRemovexattr(
	req *sysRequest,
	fd int32,
	cntr domain.ContainerIface,
	syscallName string) (*sysResponse, error) {

	// Extract the "path" and "name" syscall attributes.
	parsedArgs, err := t.memParser.ReadSyscallStringArgs(
		req.Pid,
		[]memParserDataElem{
			{req.Data.Args[0], unix.PathMax, nil},
			{req.Data.Args[1], unix.PathMax, nil},
		},
	)
	if err != nil {
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}
	path := parsedArgs[0]
	name := parsedArgs[1]

	si := &removexattrSyscallInfo{
		syscallCtx: syscallCtx{
			syscallNum:  int32(req.Data.Syscall),
			syscallName: syscallName,
			reqId:       req.ID,
			pid:         req.Pid,
			cntr:        cntr,
			tracer:      t,
		},
		path: path,
		name: name,
	}

	return si.processRemovexattr()
}

func (t *syscallTracer) processFremovexattr(
	req *sysRequest,
	fd int32,
	cntr domain.ContainerIface) (*sysResponse, error) {

	pathFd := int32(req.Data.Args[0])

	// Extract "name" syscall attribute.
	parsedArgs, err := t.memParser.ReadSyscallStringArgs(
		req.Pid,
		[]memParserDataElem{{req.Data.Args[1], unix.PathMax, nil}},
	)
	if err != nil {
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}
	name := parsedArgs[0]

	si := &removexattrSyscallInfo{
		syscallCtx: syscallCtx{
			syscallNum: int32(req.Data.Syscall),
			reqId:      req.ID,
			pid:        req.Pid,
			cntr:       cntr,
			tracer:     t,
		},
		pathFd: pathFd,
		name:   name,
	}

	return si.processRemovexattr()
}

func (t *syscallTracer) processListxattr(
	req *sysRequest,
	fd int32,
	cntr domain.ContainerIface,
	syscallName string) (*sysResponse, error) {

	// Extract "path" syscall attribute.
	parsedArgs, err := t.memParser.ReadSyscallStringArgs(
		req.Pid,
		[]memParserDataElem{{req.Data.Args[0], unix.PathMax, nil}},
	)
	if err != nil {
		return t.createErrorResponse(req.ID, syscall.EPERM), nil
	}
	path := parsedArgs[0]

	// "addr" is the mem address where the syscall's result is stored; it's an
	// address in the virtual memory of the process that performed the syscall.
	// We will write the result there.
	addr := uint64(req.Data.Args[1])

	// "size" is the number of bytes in the buffer pointed to by "addr"; we must
	// never write more than this amount of bytes into that buffer. If set to 0
	// then listxattr will return the size of the extended attribute (and
	// not write into the buffer pointed to by "addr").
	size := uint64(req.Data.Args[2])

	si := &listxattrSyscallInfo{
		syscallCtx: syscallCtx{
			syscallNum:  int32(req.Data.Syscall),
			syscallName: syscallName,
			reqId:       req.ID,
			pid:         req.Pid,
			cntr:        cntr,
			tracer:      t,
		},
		path: path,
		addr: addr,
		size: size,
	}

	return si.processListxattr()
}

func (t *syscallTracer) processFlistxattr(
	req *sysRequest,
	fd int32,
	cntr domain.ContainerIface) (*sysResponse, error) {

	pathFd := int32(req.Data.Args[0])

	// "addr" is the mem address where the syscall's result is stored; it's an
	// address in the virtual memory of the process that performed the syscall.
	// We will write the result there.
	addr := uint64(req.Data.Args[1])

	// "size" is the number of bytes in the buffer pointed to by "addr"; we must
	// never write more than this amount of bytes into that buffer. If set to 0
	// then listxattr will return the size of the extended attribute (and
	// not write into the buffer pointed to by "addr").
	size := uint64(req.Data.Args[2])

	si := &listxattrSyscallInfo{
		syscallCtx: syscallCtx{
			syscallNum: int32(req.Data.Syscall),
			reqId:      req.ID,
			pid:        req.Pid,
			cntr:       cntr,
			tracer:     t,
		},
		pathFd: pathFd,
		addr:   addr,
		size:   size,
	}

	return si.processListxattr()
}

func (t *syscallTracer) processReboot(
	req *sysRequest,
	fd int32,
	cntrID domain.ContainerIface) (*sysResponse, error) {

	logrus.Warnf("Received reboot syscall")

	return t.createSuccessResponse(req.ID), nil
}

func (t *syscallTracer) processSwapon(
	req *sysRequest,
	fd int32,
	cntr domain.ContainerIface) (*sysResponse, error) {

	logrus.Warnf("Received swapon syscall")

	return t.createSuccessResponse(req.ID), nil
}

func (t *syscallTracer) processSwapoff(
	req *sysRequest,
	fd int32,
	cntr domain.ContainerIface) (*sysResponse, error) {

	logrus.Warnf("Received swapoff syscall")

	return t.createSuccessResponse(req.ID), nil
}

func (t *syscallTracer) processOpenat2(
	req *sysRequest,
	fd int32,
	cntr domain.ContainerIface) (*sysResponse, error) {

	const openHowSize = int(unsafe.Sizeof(unix.OpenHow{}))

	dirFd := int32(req.Data.Args[0])
	howAddr := req.Data.Args[2]
	howSize := int(req.Data.Args[3])

	// Only handle requests that pass a full open_how struct; otherwise let the kernel handle it.
	if howAddr == 0 || howSize < openHowSize {
		logrus.Debugf("openat2 skip: missing or short open_how (pid %d, addr 0x%x, size %d)", req.Pid, howAddr, howSize)
		return t.createContinueResponse(req.ID), nil
	}

	pathArgs, err := t.memParser.ReadSyscallStringArgs(
		req.Pid,
		[]memParserDataElem{{req.Data.Args[1], unix.PathMax, nil}},
	)
	if err != nil || len(pathArgs) == 0 {
		logrus.Debugf("openat2 skip: failed reading path (pid %d, err %v)", req.Pid, err)
		return t.createContinueResponse(req.ID), nil
	}

	unsafePath := filepath.Clean(pathArgs[0])

	howData, err := t.memParser.ReadSyscallBytesArgs(
		req.Pid,
		[]memParserDataElem{{howAddr, openHowSize, nil}},
	)
	if err != nil || len(howData) == 0 {
		logrus.Debugf("openat2 skip: failed reading open_how (pid %d, err %v)", req.Pid, err)
		return t.createContinueResponse(req.ID), nil
	}

	howBytes := []byte(howData[0])
	if len(howBytes) < openHowSize {
		logrus.Debugf("openat2 skip: open_how too short after read (pid %d, size %d)", req.Pid, len(howBytes))
		return t.createContinueResponse(req.ID), nil
	}

	flags := binary.LittleEndian.Uint64(howBytes[:8])
	resolve := binary.LittleEndian.Uint64(howBytes[16:24])

	const expectedFlags = unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC
	const expectedResolve = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV | unix.RESOLVE_NO_MAGICLINKS

	if flags&expectedFlags != expectedFlags || resolve&expectedResolve != expectedResolve {
		logrus.Debugf("openat2 skip: flags/resolve mismatch (pid %d, flags 0x%x resolve 0x%x)", req.Pid, flags, resolve)
		return t.createContinueResponse(req.ID), nil
	}

	process := t.service.prs.ProcessCreate(req.Pid, 0, 0)

	dirPath, err := process.GetFd(dirFd)
	if err != nil {
		logrus.Debugf("openat2 skip: failed GetFd on dirfd %d (pid %d, err %v)", dirFd, req.Pid, err)
		return t.createContinueResponse(req.ID), nil
	}
	dirPath = filepath.Clean(dirPath)

	fullPath := unsafePath
	if !filepath.IsAbs(fullPath) {
		fullPath = filepath.Join(dirPath, fullPath)
	}
	fullPath = filepath.Clean(fullPath)

	if !strings.HasPrefix(dirPath, "/proc") || !strings.HasPrefix(fullPath, "/proc") {
		logrus.Debugf("openat2 skip: not under /proc (pid %d, dir %s, path %s)", req.Pid, dirPath, fullPath)
		return t.createContinueResponse(req.ID), nil
	}

	mh := t.service.mts.MountHelper()
	if mh == nil {
		logrus.Debugf("openat2 skip: mount helper unavailable (pid %d)", req.Pid)
		return t.createContinueResponse(req.ID), nil
	}

	mip, err := t.service.mts.NewMountInfoParser(cntr, process, true, true, false)
	if err != nil {
		logrus.Debugf("openat2 skip: mount info parser error (pid %d, err %v)", req.Pid, err)
		return t.createContinueResponse(req.ID), nil
	}

	var managedProcPath bool
	for _, procMount := range mh.ProcMounts() {
		procMount = filepath.Clean(procMount)

		if fullPath == procMount || strings.HasPrefix(fullPath, procMount+"/") {
			if mip.IsSysboxfsSubmount(procMount) || mip.IsSysboxfsBaseMount(procMount) {
				managedProcPath = true
				break
			}
		}
	}

	if !managedProcPath {
		logrus.Debugf("openat2 skip: path not sysboxfs-managed proc entry (pid %d, path %s)", req.Pid, fullPath)
		return t.createContinueResponse(req.ID), nil
	}

	binary.LittleEndian.PutUint64(howBytes[16:24], resolve&^uint64(unix.RESOLVE_NO_XDEV))

	if err := t.memParser.WriteSyscallBytesArgs(
		req.Pid,
		[]memParserDataElem{{howAddr, openHowSize, howBytes}},
	); err != nil {
		logrus.Debugf("failed to patch openat2 resolve flags on pid %d: %v", req.Pid, err)
		return t.createContinueResponse(req.ID), nil
	}

	logrus.Debugf("allowing openat2 on %s by clearing RESOLVE_NO_XDEV (pid %d)", fullPath, req.Pid)
	return t.createContinueResponse(req.ID), nil
}

func (t *syscallTracer) processSchedGetaffinity(
	req *sysRequest,
	fd int32,
	cntr domain.ContainerIface) (*sysResponse, error) {

	pid := int32(req.Data.Args[0])
	cpusetSize := int(req.Data.Args[1])
	maskAddr := req.Data.Args[2]

	if cpusetSize <= 0 || cpusetSize > int(unsafe.Sizeof(unix.CPUSet{})) || maskAddr == 0 {
		logrus.Debugf("sched_getaffinity skip: invalid arguments (pid %d, cpusetSize %d, maskAddr %d, pid %d)", req.Pid, cpusetSize, maskAddr, pid)
		return t.createContinueResponse(req.ID), nil
	}

	targetPid := int32(req.Pid)
	if pid != 0 {
		hostPid, err := translatePidFromNs(int32(req.Pid), pid)
		if err != nil {
			logrus.Debugf("sched_getaffinity skip: failed translating pid %d in namespace of %d: %v", pid, req.Pid, err)
			return t.createContinueResponse(req.ID), nil
		}
		targetPid = hostPid
	}
	cpuLimit, err := cpuLimitForPid(targetPid)
	if err != nil {
		logrus.Debugf("sched_getaffinity skip: cpu limit lookup failed for pid %d: %v", targetPid, err)
		return t.createContinueResponse(req.ID), nil
	}
	if cpuLimit <= 0 {
		logrus.Debugf("sched_getaffinity skip: cpu limit is 0 for pid %d", targetPid)
		return t.createContinueResponse(req.ID), nil
	}

	mask := unix.CPUSet{}
	mask.Zero()
	if err := unix.SchedGetaffinity(int(targetPid), &mask); err != nil {
		logrus.Debugf("sched_getaffinity skip: getaffinity failed for pid %d: %v", targetPid, err)
		return t.createContinueResponse(req.ID), nil
	}
	tot := mask.Count()
	if tot <= cpuLimit {
		logrus.Debugf("sched_getaffinity skip: total CPUs is less than or equal to cpu limit for pid %d", targetPid)
		return t.createContinueResponse(req.ID), nil
	}
	count := 0
	for i := range mask {
		for j := 0; j < 8*int(unsafe.Sizeof(mask[0])); j++ {
			if mask[i]&(1<<j) != 0 {
				if count >= cpuLimit {
					mask[i] &^= 1 << j
				}
				count++
			}
		}
		if count >= cpuLimit {
			cpusetSize = (i + 1) * int(unsafe.Sizeof(mask[0]))
			break
		}
	}

	if err := t.memParser.WriteSyscallBytesArgs(
		req.Pid,
		[]memParserDataElem{{maskAddr, cpusetSize, unsafe.Slice((*byte)(unsafe.Pointer(&mask)), cpusetSize)}},
	); err != nil {
		logrus.Debugf("sched_getaffinity skip: failed writing mask for pid %d: %v", req.Pid, err)
		return t.createContinueResponse(req.ID), nil
	}

	return t.createSuccessResponseWithRetValue(req.ID, uint64(cpusetSize)), nil
}

func cpuLimitForPid(pid int32) (int, error) {
	cgroupsMap, err := cgroups.ParseCgroupFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return 0, err
	}

	if cgroups.IsCgroup2UnifiedMode() {
		cgPath, ok := cgroupsMap[""]
		if !ok {
			return 0, fmt.Errorf("missing cgroup v2 entry")
		}
		return cpuLimitForCgroup2(cgPath)
	}

	cgPath, ok := cgroupsMap["cpu"]
	if !ok {
		return 0, nil
	}

	mounts, err := cgroups.GetCgroupMounts(false)
	if err != nil {
		return 0, err
	}

	var cpuMount string
	for _, m := range mounts {
		for _, subsys := range m.Subsystems {
			if subsys == "cpu" {
				cpuMount = m.Mountpoint
				break
			}
		}
		if cpuMount != "" {
			break
		}
	}

	if cpuMount == "" {
		return 0, fmt.Errorf("cpu cgroup mountpoint not found")
	}

	return cpuLimitForCgroup1(cpuMount, cgPath)
}

func cpuLimitForCgroup1(cpuMount, cgPath string) (int, error) {
	for path := cgPath; ; {
		limit, unlimited, err := cpuLimitFromQuotaFiles(
			filepath.Join(cpuMount, strings.TrimPrefix(path, "/"), "cpu.cfs_quota_us"),
			filepath.Join(cpuMount, strings.TrimPrefix(path, "/"), "cpu.cfs_period_us"),
		)
		if err != nil {
			return 0, err
		}
		if !unlimited && limit > 0 {
			return limit, nil
		}

		parent := parentCgroupPath(path)
		if parent == "" {
			return 0, nil
		}
		path = parent
	}
}

func cpuLimitForCgroup2(cgPath string) (int, error) {
	for path := cgPath; ; {
		limit, unlimited, err := cpuLimitFromMax(filepath.Join("/sys/fs/cgroup", strings.TrimPrefix(path, "/"), "cpu.max"))
		if err != nil {
			return 0, err
		}
		if !unlimited && limit > 0 {
			return limit, nil
		}

		parent := parentCgroupPath(path)
		if parent == "" {
			return 0, nil
		}
		path = parent
	}
}

func cpuLimitFromMax(path string) (int, bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, false, err
	}

	fields := strings.Fields(string(data))
	if len(fields) < 2 || fields[0] == "max" {
		return 0, true, nil
	}

	quota, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil {
		return 0, false, err
	}

	period, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil {
		return 0, false, err
	}

	limit := quotaToLimit(quota, period)
	if limit <= 0 {
		return 0, true, nil
	}

	return limit, false, nil
}

func cpuLimitFromQuotaFiles(quotaPath, periodPath string) (int, bool, error) {
	quota, err := readCgroupInt(quotaPath)
	if err != nil {
		return 0, false, err
	}

	period, err := readCgroupInt(periodPath)
	if err != nil {
		return 0, false, err
	}

	if quota <= 0 || period <= 0 {
		return 0, true, nil
	}

	return quotaToLimit(quota, period), false, nil
}

func parentCgroupPath(path string) string {
	cleaned := filepath.Clean("/" + strings.TrimPrefix(path, "/"))
	if cleaned == "/" {
		return ""
	}
	parent := filepath.Dir(cleaned)
	if parent == "/" {
		return ""
	}
	return parent
}

// translatePidFromNs resolves a pid relative to a task's pid namespace into a host pid.
func translatePidFromNs(taskPid int32, nsPid int32) (int32, error) {
	nsLink, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/pid", taskPid))
	if err != nil {
		return 0, fmt.Errorf("read pid ns for %d: %w", taskPid, err)
	}

	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0, fmt.Errorf("readdir /proc: %w", err)
	}

	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		hostPid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}

		link, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/pid", hostPid))
		if err != nil || link != nsLink {
			continue
		}

		status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", hostPid))
		if err != nil {
			continue
		}

		if pidInNsMatches(status, int(nsPid)) {
			return int32(hostPid), nil
		}
	}

	return 0, fmt.Errorf("pid %d not found in namespace %s", nsPid, nsLink)
}

func pidInNsMatches(status []byte, target int) bool {
	scanner := bufio.NewScanner(bytes.NewReader(status))
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "NSpid:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return false
		}
		last := fields[len(fields)-1]
		val, err := strconv.Atoi(last)
		if err != nil {
			return false
		}
		return val == target
	}
	return false
}

func quotaToLimit(quota, period int64) int {
	if quota <= 0 || period <= 0 {
		return 0
	}

	return int((quota + period - 1) / period)
}

func readCgroupInt(path string) (int64, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}

	val, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return 0, err
	}

	return val, nil
}

func (t *syscallTracer) createSuccessResponse(id uint64) *sysResponse {

	resp := &sysResponse{
		ID:    id,
		Error: 0,
		Val:   0,
		Flags: 0,
	}

	return resp
}

func (t *syscallTracer) createSuccessResponseWithRetValue(id, val uint64) *sysResponse {

	resp := &sysResponse{
		ID:    id,
		Error: 0,
		Val:   val,
		Flags: 0,
	}

	return resp
}

func (t *syscallTracer) createContinueResponse(id uint64) *sysResponse {

	resp := &sysResponse{
		ID:    id,
		Error: 0,
		Val:   0,
		Flags: libseccomp.NotifRespFlagContinue,
	}

	return resp
}

func (t *syscallTracer) createErrorResponse(id uint64, err error) *sysResponse {

	// Override the passed error if this one doesn't match the supported type.
	rcvdError, ok := err.(syscall.Errno)
	if !ok {
		rcvdError = syscall.EINVAL
	}

	resp := &sysResponse{
		ID:    id,
		Error: int32(rcvdError),
		Val:   0,
		Flags: 0,
	}

	return resp
}
