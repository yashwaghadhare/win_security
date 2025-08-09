
# To install all the dependencies, run:
# pip install pywin32 psutil wmi

# To install the service, use:
# python [path]/win_security.py install

# To start the service, use:
# python [path]/win_security.py start

# To stop the service, use:
# python [path]/win_security.py stop

# To remove the service, use:
# python [path]/win_security.py remove

# Windows service and system monitoring imports
import win32serviceutil
import win32service
import win32event
import servicemanager
import psutil  # For process and network monitoring
import wmi     # For hardware (USB) monitoring
import time
from datetime import datetime


# Path to the CSV log file
LOG_FILE = "C:\\activity_log.csv"

# Initialize WMI interface for hardware queries
c = wmi.WMI()

# State tracking for process, USB, and port changes
old_pids = set(psutil.pids())
old_usb_devices = set()
old_ports = set()


def log_event(event_type, app="", pid="", details="", extra=""):
    """
    Writes a structured log entry to the CSV file.
    event_type: Type of event (e.g., PROCESS_OPEN, USB_INSERT)
    app: Application/process name (if applicable)
    pid: Process ID (if applicable)
    details: Additional details (e.g., port, device info)
    extra: Any extra information
    """
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')},{event_type},{app},{pid},{details},{extra}\n")


def check_process_changes():
    """
    Detects new and closed processes by comparing current and previous PID sets.
    Logs process open/close events.
    """
    global old_pids
    current_pids = set(psutil.pids())
    new_pids = current_pids - old_pids
    closed_pids = old_pids - current_pids

    # Log new processes
    for pid in new_pids:
        try:
            proc = psutil.Process(pid)
            log_event("PROCESS_OPEN", proc.name(), pid)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

    # Log closed processes
    for pid in closed_pids:
        log_event("PROCESS_CLOSE", "", pid)

    old_pids = current_pids


def check_usb_devices():
    """
    Detects USB device insertions and removals using WMI.
    Logs USB_INSERT and USB_REMOVE events.
    """
    global old_usb_devices
    current_usb_devices = set()

    # Enumerate all USB disk drives
    for disk in c.Win32_DiskDrive():
        if "USB" in str(disk.InterfaceType):
            current_usb_devices.add(disk.DeviceID)

    # Log inserted USB devices
    for device in current_usb_devices - old_usb_devices:
        log_event("USB_INSERT", "", "", device)

    # Log removed USB devices
    for device in old_usb_devices - current_usb_devices:
        log_event("USB_REMOVE", "", "", device)

    old_usb_devices = current_usb_devices


def check_ports():
    """
    Detects opened and closed network ports by comparing current and previous port sets.
    Logs PORT_OPEN and PORT_CLOSE events.
    """
    global old_ports
    current_ports = set()

    # Enumerate all listening/established network connections
    for conn in psutil.net_connections(kind='inet'):
        if conn.status in [psutil.CONN_LISTEN, psutil.CONN_ESTABLISHED] and conn.pid:
            try:
                proc = psutil.Process(conn.pid)
                entry = (proc.name(), conn.pid, f"{conn.laddr.ip}:{conn.laddr.port}", conn.status)
                current_ports.add(entry)
            except (psutil.NoSuchProcess, psutil.AccessDenied, AttributeError):
                pass

    # Log newly opened ports
    for entry in current_ports - old_ports:
        log_event("PORT_OPEN", entry[0], entry[1], entry[2], entry[3])

    # Log closed ports
    for entry in old_ports - current_ports:
        log_event("PORT_CLOSE", entry[0], entry[1], entry[2], entry[3])

    old_ports = current_ports


# Windows Service class for background activity logging
class ActivityLoggerService(win32serviceutil.ServiceFramework):
    _svc_name_ = "ActivityLoggerService"
    _svc_display_name_ = "Activity Logger Service"
    _svc_description_ = "Logs app open/close, USB events, and ports to a CSV file."

    def __init__(self, args):
        # Initialize the service framework
        win32serviceutil.ServiceFramework.__init__(self, args)
        self.stop_event = win32event.CreateEvent(None, 0, 0, None)
        self.running = True

    def SvcStop(self):
        # Called when the service is being stopped
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        win32event.SetEvent(self.stop_event)
        self.running = False

    def SvcDoRun(self):
        # Called when the service is started
        servicemanager.LogMsg(servicemanager.EVENTLOG_INFORMATION_TYPE,
                              servicemanager.PYS_SERVICE_STARTED,
                              (self._svc_name_, ''))
        self.main()

    def main(self):
        """
        Main service loop: periodically checks for process, USB, and port changes.
        """
        log_event("SERVICE_START")
        while self.running:
            check_process_changes()
            check_usb_devices()
            check_ports()
            time.sleep(5)


# Entry point for running as a script or installing the service
if __name__ == '__main__':
    win32serviceutil.HandleCommandLine(ActivityLoggerService)
