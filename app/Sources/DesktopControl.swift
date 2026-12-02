import AppKit
import Darwin
import Foundation

struct DesktopControlRequest: Decodable, CustomStringConvertible {
    let id: String
    let action: String
    let service: String?
    let value: String?
    let username: String?
    let password: String?
    let confirmation: String?
    static let actions: Set<String> = ["snapshot", "setup", "setup-pause", "setup-resume", "reveal-app", "refresh", "chrome-folder", "chrome-profile", "keychain", "phone-open", "phone-check", "authn8-open", "authn8-resume", "authn8-private", "authn8-profile", "extension-setup", "assignment", "service-start", "service-credentials", "credentials", "aws-account", "slack-workspace", "slack-password-start", "slack-password-submit", "source-scan", "source-skip", "source-inventory", "source-select", "resume", "pause", "cancel", "transfer-prepare", "transfer-verify", "transfer-repeat", "transfer-restart", "transfer-refresh", "transfer-retry", "transfer-copy", "meta-scope", "shutdown"]
    static func parse(_ data: Data) throws -> DesktopControlRequest {
        guard data.count <= 32768, let object = try JSONSerialization.jsonObject(with:data) as? [String:Any],
              Set(object.keys).isSubset(of:["id","action","service","value","username","password","confirmation"]) else { throw Failure.invalid }
        let request = try JSONDecoder().decode(Self.self,from:data)
        guard request.id.range(of:#"^[A-Za-z0-9-]{1,64}$"#,options:.regularExpression) != nil,
              actions.contains(request.action), [request.value,request.username,request.password,request.confirmation].allSatisfy({($0?.utf8.count ?? 0)<=8192}) else { throw Failure.invalid }
        return request
    }
    enum Failure: Error { case invalid }
    var description: String { "DesktopControlRequest(redacted)" }
}

final class DesktopControlHost {
    static let shared = DesktopControlHost()
    static var requested: Bool { ProcessInfo.processInfo.arguments.contains("--desktop-control") }
    private var descriptor: Int32 = -1
    private var path: String?
    private var model: DemoViewModel?
    private var handled = Set<String>()
    private var orderedIDs: [String] = []
    private var parentWatch: Timer?
    private let worker = DispatchQueue(label:"com.demo.mfa.desktop-control")
    var isAttached: Bool { descriptor >= 0 }

    func attach(_ model: DemoViewModel) -> Bool {
        guard Self.requested else { return false }
        if descriptor >= 0 { return true }
        let args=ProcessInfo.processInfo.arguments
        guard let index=args.firstIndex(of:"--desktop-control"),args.indices.contains(index+1) else { return false }
        let target=args[index+1], parent=URL(fileURLWithPath:target).deletingLastPathComponent()
        guard target.utf8.count<104, !target.utf8.contains(0), target.hasPrefix("/"), !FileManager.default.fileExists(atPath:target),
              let attributes=try? FileManager.default.attributesOfItem(atPath:parent.path),
              attributes[.type] as? FileAttributeType == .typeDirectory,
              (attributes[.ownerAccountID] as? NSNumber)?.uint32Value == getuid(),
              ((attributes[.posixPermissions] as? NSNumber)?.intValue ?? 0)&0o077 == 0 else { return false }
        var address=sockaddr_un(); address.sun_family=sa_family_t(AF_UNIX);address.sun_len=UInt8(MemoryLayout<sockaddr_un>.size)
        withUnsafeMutableBytes(of:&address.sun_path) { buffer in
            buffer.initializeMemory(as:UInt8.self,repeating:0)
            buffer.copyBytes(from:Array(target.utf8))
        }
        let fd=socket(AF_UNIX,SOCK_STREAM,0)
        guard fd>=0 else { return false }
        let bound=withUnsafePointer(to:&address) { p in p.withMemoryRebound(to:sockaddr.self,capacity:1) { Darwin.bind(fd,$0,socklen_t(MemoryLayout<sockaddr_un>.size)) } }
        guard bound==0, chmod(target,0o600)==0, listen(fd,4)==0 else { close(fd); return false }
        self.descriptor=fd; self.path=target; self.model=model
        ProcessInfo.processInfo.disableAutomaticTermination("MFA desktop workflow")
        let ownerPID:pid_t? = args.firstIndex(of:"--desktop-parent").flatMap { index in
            args.indices.contains(index+1) ? pid_t(args[index+1]) : nil
        }
        let timer=Timer(timeInterval:2,repeats:true) { [weak self] _ in
            let parentStopped = ownerPID.map { $0>1 && kill($0,0) != 0 && errno == ESRCH } ?? false
            if parentStopped || !FileManager.default.fileExists(atPath:target) { self?.shutdown() }
        }
        RunLoop.main.add(timer,forMode:.common);parentWatch=timer
        worker.async { [weak self] in self?.serve(fd) }
        return true
    }
    private func serve(_ fd:Int32) {
        while descriptor==fd {
            let client=accept(fd,nil,nil)
            if client<0 { return }
            defer { close(client) }
            var uid:uid_t=0, gid:gid_t=0
            guard getpeereid(client,&uid,&gid)==0,uid==getuid() else { continue }
            var timeout=timeval(tv_sec:3,tv_usec:0),one:Int32=1
            setsockopt(client,SOL_SOCKET,SO_RCVTIMEO,&timeout,socklen_t(MemoryLayout<timeval>.size))
            setsockopt(client,SOL_SOCKET,SO_SNDTIMEO,&timeout,socklen_t(MemoryLayout<timeval>.size))
            setsockopt(client,SOL_SOCKET,SO_NOSIGPIPE,&one,socklen_t(MemoryLayout<Int32>.size))
            var data=Data(),buffer=[UInt8](repeating:0,count:4096)
            while data.count<=32768 && !data.contains(10) {
                let count=recv(client,&buffer,buffer.count,0)
                if count<=0 { break }
                data.append(contentsOf:buffer.prefix(count))
            }
            guard let newline=data.firstIndex(of:10),newline==data.count-1,
                  let request=try? DesktopControlRequest.parse(Data(data.prefix(upTo:newline))) else { continue }
            let finished=DispatchSemaphore(value:0)
            var reply:[String:Any]=["id":request.id,"ok":false,"error":"busy"]
            DispatchQueue.main.async { [weak self] in
                if let self=self { reply=self.handle(request) }
                finished.signal()
            }
            guard finished.wait(timeout:.now()+2) == .success,
                  var output=try? JSONSerialization.data(withJSONObject:reply),output.count<=524288 else { continue }
            output.append(10)
            output.withUnsafeBytes { raw in
                var sent=0
                while sent<raw.count {
                    let count=send(client,raw.baseAddress!.advanced(by:sent),raw.count-sent,0)
                    if count<=0 { break };sent+=count
                }
            }
        }
    }
    private func handle(_ request:DesktopControlRequest)->[String:Any] {
        guard let vm=model else { return ["id":request.id,"ok":false,"error":"unavailable"] }
        if request.action != "snapshot",handled.contains(request.id) { return ["id":request.id,"ok":true,"duplicate":true,"state":vm.desktopSnapshot] }
        if request.action != "snapshot" { FlowLog.shared.record(.desktopControl,reason:"start",action:request.action) }
        let service=request.service.flatMap(SourceService.init(rawValue:))
        switch request.action {
        case "snapshot": break
        case "setup": vm.startAccessSetup()
        case "setup-pause": vm.pauseAccessSetup()
        case "setup-resume": vm.continueAccessSetup()
        case "reveal-app":
            // The tester needs this exact helper in macOS settings, never a caller-supplied path.
            NSWorkspace.shared.activateFileViewerSelecting([Bundle.main.bundleURL])
        case "refresh": vm.refreshChecks()
        case "chrome-folder": vm.chooseChromeFolder()
        case "chrome-profile":
            guard let value=request.value,vm.chromeProfiles.contains(where:{$0.id==value}) else { return failure(request) }
            vm.selectedProfileID=value
        case "keychain": vm.restoreAssignedProvisioning(force:true)
        case "phone-open": vm.openPhoneMirroring()
        case "phone-check": vm.checkPhoneConnection()
        case "authn8-open": vm.openDashboard()
        case "authn8-resume": vm.resumeAuthN8SignIn()
        case "authn8-private": vm.selectManagedAuthN8()
        case "authn8-profile": vm.selectBrowserMode(.regularProfile)
        case "extension-setup": vm.openExtensionSetup()
        case "assignment":
            guard let raw=request.value,let url=URL(string:raw) else { return failure(request) };vm.acceptOnboardingURL(url)
        case "service-start":
            guard let service=service,!vm.transferBusy else { return failure(request) };vm.startServiceFlow(service)
        case "service-credentials":
            guard let service=service,let username=request.username,let password=request.password else { return failure(request) };vm.setSourceLogin(service,username:username,password:password)
        case "credentials":
            guard let password=request.password else { return failure(request) };vm.supplyRequestedCredentials(username:request.username ?? "",password:password)
        case "slack-workspace": guard let value=request.value else { return failure(request) };vm.selectSlackWorkspace(value)
        case "aws-account": guard let value=request.value else { return failure(request) };vm.selectAWSAccount(value)
        case "slack-password-start": vm.startSlackPasswordSetup()
        case "slack-password-submit":
            guard let password=request.password,let confirmation=request.confirmation else { return failure(request) };vm.submitSlackPasswordSetup(password:password,confirmation:confirmation)
        case "source-scan": vm.discoverSources()
        case "source-skip": guard let value=request.value,let source=AuthenticatorSource(rawValue:value) else { return failure(request) };vm.toggleSourceSkipped(source)
        case "source-inventory": vm.readSourceAccounts(.duo)
        case "source-select": guard let value=request.value else { return failure(request) };vm.toggleSourceAccount(value)
        case "pause": vm.pauseSourceSignIn();vm.pauseAuthenticatorTransfer()
        case "resume": vm.resumeSourceSignIn();vm.resumeAuthenticatorTransfer()
        case "cancel": vm.cancelSourceSignIn();vm.cancelAuthenticatorTransfer()
        case "transfer-prepare": vm.prepareAuthenticatorTransfer()
        case "transfer-verify": guard let service=service else { return failure(request) };vm.verifyImportedAuthenticator(service)
        case "transfer-repeat": guard let service=service,!vm.transferBusy else { return failure(request) };vm.repeatVerifiedTransfer(service)
        case "transfer-restart": guard let service=service,!vm.transferBusy else { return failure(request) };vm.restartUnconfirmedTransfer(service)
        case "transfer-refresh": vm.refreshTransferCode()
        case "transfer-retry": vm.fillTransferCode()
        case "transfer-copy": vm.copyTransferCode()
        case "meta-scope": vm.approveSharedMetaAccount()
        case "shutdown":
            shutdown()
        default: return failure(request)
        }
        if request.action != "snapshot" {
            handled.insert(request.id);orderedIDs.append(request.id)
            if orderedIDs.count>256 { handled.remove(orderedIDs.removeFirst()) }
            FlowLog.shared.record(.desktopControl,reason:"success",action:request.action)
        }
        return ["id":request.id,"ok":true,"state":vm.desktopSnapshot]
    }
    private func failure(_ request:DesktopControlRequest)->[String:Any] {
        FlowLog.shared.record(.desktopControl,reason:"failed",action:request.action)
        return ["id":request.id,"ok":false,"error":"invalid_request"]
    }
    private func shutdown() {
        parentWatch?.invalidate()
        model?.cancelSourceSignIn();model?.cancelAuthN8SignIn();model?.cancelProvisioning()
        model?.cancelSourceScan();model?.cancelAccountInventory();model?.stopPollingChecks()
        DispatchQueue.main.async { NSApp.terminate(nil) }
    }
    deinit { parentWatch?.invalidate();if descriptor>=0 { close(descriptor) };if let path=path { unlink(path) } }
}

extension DemoViewModel {
    var desktopSnapshot:[String:Any] {
        let access:[(String,String,Bool)] = [
            ("accessibility","Allow app control",accessibilityOK), ("screenRecording","Allow screen recording",screenRecordingOK),
            ("appManagement","Allow app management",appManagementGranted==true), ("chromeProfile","Choose Chrome profile",chromeProfileAccessOK && selectedProfile != nil),
            ("keychain","Unlock saved assignment",keychainAccessChecked),("phone","Connect your iPhone",iphoneConnected)]
        var request:[String:Any]=["kind":"none"]
        if sourceLoginState == .paused(.sharedMetaAccount) { request=["kind":"metaScope","message":sourceLoginState.message] }
        else if showSourceCredentials { request=["kind":"credentials","field":missingCredentialKind.rawValue,"service":activeSourceService?.rawValue ?? "","username":activeSourceService.flatMap { sourceLogins[$0]?.username } ?? "","message":sourceLoginState.message] }
        else if showSlackWorkspace { request=["kind":"workspace"] }
        else if showSlackPasswordSetup { request=["kind":"slackPassword","ready":slackPasswordSetupState == .ready,"message":slackPasswordSetupState.message] }
        else if showAWSAccount { request=["kind":"awsAccount","service":"aws","message":sourceLoginMessage] }
        return ["version":1,"access":access.map {["id":$0.0,"title":$0.1,"ready":$0.2]},
                "setupMessage":setupAccessMessage,"setupActive":setupAccessActive,"setupPaused":setupAccessPaused,"phoneMessage":phoneSetupStatus,"authn8Ready":testerIdentityVerified,"authn8CanResume":signInState.canResume,
                "assignmentReady":credentialsProvisioned,"assignmentMessage":provisioningMessage,"authn8Message":authn8Status,"browserMode":authn8ModeLabel,"managedBrowser":useManagedAuthN8,"extensionReady":extensionInstalled,
                "profiles":chromeProfiles.map {["id":$0.id,"name":$0.name]},"selectedProfile":selectedProfileID,
                "services":SourceService.migrationOrder.map { ["id":$0.rawValue,"name":$0.name,"message":sourceProgressMessage($0),"verified":hasVerifiedAuthenticator($0),"imported":hasImportedAuthenticator($0),"hasCredentials":sourceLogins[$0] != nil] },
                "activeService":activeSourceService?.rawValue ?? "","sourceMessage":sourceLoginState.message,"transferMessage":transferState.message,
                "transferPhase":String(describing:transferState),"sourcePhase":String(describing:sourceLoginState),
                "busy":transferBusy,"request":request,"canScanSources":canDiscoverSources,"sourceScanRunning":sourceScanRunning,
                "inventoryRunning":inventoryRunning,"inventoryMessage":inventoryMessage,
                "inventory":inventoryAccounts.map {["id":$0.id,"issuer":$0.issuer,"account":$0.account,"selectable":$0.canSelect,"selected":selectedSourceAccountIDs.contains($0.id)]},
                "sources":sourceResults.map {["id":$0.id.rawValue,"name":$0.id.name,"status":$0.status.rawValue]}]
    }
}
