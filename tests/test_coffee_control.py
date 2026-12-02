#!/usr/bin/env python3
"""Stop and Skip actually control a running built-in (Python) stage.

Two faults were reported: Skip would freeze the app, and Stop sometimes did
nothing and the chain carried on to the next check. Both came from the same
place — a built-in probe runs on a worker thread, and (a) its progress/finished
signals were wired to bare lambdas, so GUI calls ran on the worker thread
(undefined behaviour → freeze/crash), and (b) Skip and Stop only stopped the
external command runner, which a Python probe does not use, so the probe was
never interrupted.

This drives the real window with a built-in stage whose probe blocks on the
run gate (standing in for a long network step) and checks that Skip moves on
to the next stage, Stop ends the run without advancing, and every progress
callback arrives on the GUI thread.
"""

import os
import sys
import tempfile
import time
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

PASS = FAIL = 0


def check(label, got, want=True):
    global PASS, FAIL
    if got == want:
        PASS += 1
        print(f"  \033[32m✓\033[0m {label}")
    else:
        FAIL += 1
        print(f"  \033[31m✗\033[0m {label}  (got {got!r}, wanted {want!r})")


def slow_probe(context, report):
    """A built-in probe that blocks on the gate, like a long network step.

    gate.check() returns normally while running and raises Stopped the moment
    the gate is stopped (which is how both Skip and Stop reach a Python probe).
    """
    gate = context["gate"]
    report("slow probe started")
    for _ in range(400):            # up to ~20s unless interrupted
        gate.check()                # raises Stopped when the gate is stopped
        time.sleep(0.05)
    report("slow probe finished on its own")
    return [], {}


def run_scenario(action):
    """Start a 2-stage chain (slow built-in, then a shell marker) and fire
    `action` ('skip' or 'stop') while the slow stage is running. Returns the
    recorded (key, status) order, the finish reason, and the threads progress
    ran on."""
    from PyQt6.QtWidgets import QApplication
    from PyQt6.QtCore import QTimer, QEventLoop, QThread

    app = QApplication.instance() or QApplication(sys.argv)
    from command_bridge.ui.window import CommandBridgeV5
    window = CommandBridgeV5()
    window.target = "http://127.0.0.1:9"      # never actually contacted
    window.output_dir = Path(tempfile.mkdtemp())

    def stages():
        return [
            dict(key="slow", name="slow built-in step", kind="python",
                 probe=slow_probe),
            dict(key="marker", name="marker shell step", kind="shell",
                 command="echo marker-ran"),
        ]
    window._cb_stage_list = stages

    order = []
    orig_stage = window._cb_ui_stage

    def record_stage(key, status, note):
        order.append((key, status))
        orig_stage(key, status, note)
    window._cb_ui_stage = record_stage

    gui_thread = QThread.currentThread()
    progress_threads = []
    orig_progress = window._cb_on_worker_progress

    def rec_progress(line):
        progress_threads.append(QThread.currentThread())
        orig_progress(line)
    window._cb_on_worker_progress = rec_progress

    loop = QEventLoop()
    finished = {"how": None}
    orig_finished = window._cb_ui_finished

    def done(how):
        finished["how"] = how
        orig_finished(how)
        QTimer.singleShot(50, loop.quit)
    window._cb_ui_finished = done

    # Fire the control action once the slow stage is actually running.
    def fire():
        if window._cb_worker is not None:
            if action == "skip":
                window.skip_coffee_break_stage()
            else:
                window.stop_coffee_break()
        else:
            QTimer.singleShot(100, fire)
    QTimer.singleShot(400, fire)
    QTimer.singleShot(30000, loop.quit)       # never hang the suite

    window.start_coffee_break()
    loop.exec()
    result = (list(order), finished["how"], list(progress_threads), gui_thread)
    window.close()
    return result


def main():
    print("\n\033[1mSkip interrupts a built-in stage and moves on\033[0m")
    order, how, p_threads, gui = run_scenario("skip")
    check("the slow stage started", ("slow", "running") in order)
    check("Skip marked the slow stage skipped",
          ("slow", "skipped") in order)
    check("the chain moved on to the next stage after the skip",
          ("marker", "running") in order)
    check("and the run completed", how, "completed")
    check("every progress callback ran on the GUI thread (not the worker)",
          bool(p_threads) and all(t is gui for t in p_threads))

    print("\n\033[1mStop ends the run without advancing\033[0m")
    order, how, p_threads, gui = run_scenario("stop")
    check("the slow stage started", ("slow", "running") in order)
    check("Stop reported the run stopped", how, "stopped")
    check("the next stage did NOT start after Stop",
          ("marker", "running") in order, False)
    check("progress still only ran on the GUI thread",
          all(t is gui for t in p_threads))

    print(f"\n{PASS} passed, {FAIL} failed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
