// SPDX-License-Identifier: Apache-2.0
// ProcessRunner.swift — Thread-safe streaming subprocess runner for single or
// multi-step CLI execution with live stdout/stderr callbacks and cancellation.

import Foundation

struct ProcessStepResult: Sendable {
    let spec: CommandSpec
    let exitCode: Int32
    let output: String
    let cancelled: Bool

    var succeeded: Bool { !cancelled && exitCode == 0 }
}

private final class LockedOutputBuffer: @unchecked Sendable {
    private let lock = NSLock()
    private var chunks: [String] = []

    func append(_ s: String) {
        lock.lock()
        chunks.append(s)
        lock.unlock()
    }

    func joined() -> String {
        lock.lock()
        defer { lock.unlock() }
        return chunks.joined()
    }
}

@MainActor
final class ProcessRunner {
    private var activeProcess: Process?
    private var cancelRequested = false
    private var isRunningQueue = false

    var isBusy: Bool { isRunningQueue || activeProcess != nil }

    var onBusyChanged: ((Bool, String) -> Void)?
    var onLogOutput: ((String) -> Void)?

    func runSingle(
        _ spec: CommandSpec,
        completion: @escaping @MainActor (ProcessStepResult) -> Void
    ) {
        runSequence([spec], stopOnError: true) { results in
            if let first = results.first {
                completion(first)
            } else {
                completion(ProcessStepResult(spec: spec, exitCode: -1, output: "", cancelled: true))
            }
        }
    }

    func runSequence(
        _ specs: [CommandSpec],
        stopOnError: Bool = true,
        onStepCompleted: (@MainActor (Int, ProcessStepResult) -> Void)? = nil,
        completion: @escaping @MainActor ([ProcessStepResult]) -> Void
    ) {
        guard !isBusy else {
            onLogOutput?("[BUSY] " + L("gui.toolbar.status_running", "Running") + "\n")
            return
        }
        guard !specs.isEmpty else {
            completion([])
            return
        }
        isRunningQueue = true
        cancelRequested = false
        executeStep(
            index: 0,
            specs: specs,
            stopOnError: stopOnError,
            collected: [],
            onStepCompleted: onStepCompleted,
            completion: completion
        )
    }

    func stop() {
        cancelRequested = true
        guard let proc = activeProcess, proc.isRunning else { return }
        let pid = proc.processIdentifier
        onLogOutput?("\n[STOP] Sending SIGTERM to running process (PID=\(pid))...\n")
        proc.terminate()
        DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + 1.5) {
            if proc.isRunning {
                kill(pid, SIGKILL)
            }
        }
    }

    private func executeStep(
        index: Int,
        specs: [CommandSpec],
        stopOnError: Bool,
        collected: [ProcessStepResult],
        onStepCompleted: (@MainActor (Int, ProcessStepResult) -> Void)?,
        completion: @escaping @MainActor ([ProcessStepResult]) -> Void
    ) {
        if cancelRequested || index >= specs.count {
            isRunningQueue = false
            activeProcess = nil
            onBusyChanged?(false, L("gui.toolbar.status_idle", "Idle"))
            completion(collected)
            return
        }

        let spec = specs[index]
        onBusyChanged?(true, spec.title)
        onLogOutput?("\n=== [\(spec.title)] ===\n$ \(spec.displayCommandLine)\n")

        let process = Process()
        process.executableURL = URL(fileURLWithPath: spec.executable)
        process.arguments = spec.arguments
        if let wd = spec.workingDirectory, !wd.isEmpty {
            process.currentDirectoryURL = URL(fileURLWithPath: wd)
        }

        let outPipe = Pipe()
        let errPipe = Pipe()
        process.standardOutput = outPipe
        process.standardError = errPipe

        let buffer = LockedOutputBuffer()
        let logHandler = self.onLogOutput

        let streamHandler: @Sendable (FileHandle) -> Void = { handle in
            let data = handle.availableData
            guard !data.isEmpty else {
                handle.readabilityHandler = nil
                return
            }
            let text = String(decoding: data, as: UTF8.self)
            buffer.append(text)
            DispatchQueue.main.async {
                logHandler?(text)
            }
        }

        outPipe.fileHandleForReading.readabilityHandler = streamHandler
        errPipe.fileHandleForReading.readabilityHandler = streamHandler

        process.terminationHandler = { [weak self] finishedProc in
            outPipe.fileHandleForReading.readabilityHandler = nil
            errPipe.fileHandleForReading.readabilityHandler = nil

            let remOut = outPipe.fileHandleForReading.readDataToEndOfFile()
            let remErr = errPipe.fileHandleForReading.readDataToEndOfFile()
            var tailText = ""
            if !remOut.isEmpty {
                let s = String(decoding: remOut, as: UTF8.self)
                buffer.append(s)
                tailText += s
            }
            if !remErr.isEmpty {
                let s = String(decoding: remErr, as: UTF8.self)
                buffer.append(s)
                tailText += s
            }

            let status = finishedProc.terminationStatus
            let combined = buffer.joined()

            DispatchQueue.main.async {
                guard let self else { return }
                if !tailText.isEmpty {
                    self.onLogOutput?(tailText)
                }
                let wasCancelled = self.cancelRequested
                if wasCancelled {
                    self.onLogOutput?("[CANCELLED] Process stopped (exit=\(status))\n")
                } else {
                    self.onLogOutput?("[EXIT \(status)]\n")
                }

                self.activeProcess = nil
                let result = ProcessStepResult(spec: spec, exitCode: status, output: combined, cancelled: wasCancelled)
                var nextCollected = collected
                nextCollected.append(result)
                onStepCompleted?(index, result)

                if wasCancelled || (stopOnError && status != 0) {
                    self.isRunningQueue = false
                    self.onBusyChanged?(false, wasCancelled ? L("gui.log.stopped", "Stopped") : LT("gui.log.exit_fail", "Exit {code}", ["code": "\(status)"]))
                    completion(nextCollected)
                } else {
                    self.executeStep(
                        index: index + 1,
                        specs: specs,
                        stopOnError: stopOnError,
                        collected: nextCollected,
                        onStepCompleted: onStepCompleted,
                        completion: completion
                    )
                }
            }
        }

        do {
            activeProcess = process
            try process.run()
        } catch {
            outPipe.fileHandleForReading.readabilityHandler = nil
            errPipe.fileHandleForReading.readabilityHandler = nil
            activeProcess = nil
            let errMsg = "[ERROR] Failed to launch process: \(error.localizedDescription)\n"
            onLogOutput?(errMsg)
            let result = ProcessStepResult(spec: spec, exitCode: -1, output: errMsg, cancelled: false)
            var nextCollected = collected
            nextCollected.append(result)
            onStepCompleted?(index, result)
            isRunningQueue = false
            onBusyChanged?(false, L("gui.dialog.error_title", "Error"))
            completion(nextCollected)
        }
    }
}
