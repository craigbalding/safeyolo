//! Bind each contract action to its native implementation. Adding an action
//! to the contract makes this match non-exhaustive until its owner is selected.

use safeyolo_proxy::cli_spec::Handler;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Owner {
    Host,
    Watch,
    Operator,
    Credentials,
    Services,
    Feeds,
    Signals,
    Context,
    Builtin,
    Codex,
    Coord,
    Demo,
    Dispatch,
    Factory,
    Proposals,
    Upgrade,
    Guest,
    HostPackage,
    Instance,
    Lab,
    LinuxHost,
    Project,
    Cli,
    Jobs,
    Tls,
}

pub(super) fn owner(handler: Handler) -> Owner {
    use Handler::*;
    match handler {
        AgentRename
        | AgentList
        | AgentAdd
        | AgentStart
        | AgentStop
        | AgentStatus
        | AgentConfig
        | AgentDiag
        | AgentRemove
        | AgentAttach
        | AgentShell
        | AgentWatch
        | AgentAuth
        | AgentLaunch
        | AgentCreate
        | AgentConfigure
        | AgentRetire
        | AgentCleanup
        | AgentRecover
        | AgentPresent
        | AgentPublish
        | AgentUnpublish
        | AgentPublications
        | AgentMount
        | AgentUnmount
        | Start
        | Stop
        | Status
        | Doctor
        | AgentLifecycleConfigure
        | AgentLifecycleStatus
        | AgentLifecyclePause
        | AgentLifecycleResume
        | MountList
        | MountProtect
        | MountUnprotect
        | AgentMountsAdd
        | AgentMountsUpdate
        | AgentMountsRemove
        | AgentDiagnostics
        | AgentDiagnosticsIncidents
        | AgentDiagnosticsIncident
        | AgentDiagnosticsRelays
        | AgentDiagnosticsDump
        | AgentDiagnosticsCancel
        | AgentLauncherSession
        | AgentEntrypoint
        | AgentCoordDispatch => Owner::Host,
        Watch => Owner::Watch,
        Logs
        | Resources
        | Inspect
        | TrafficFollow
        | TrafficList
        | TrafficShow
        | TrafficBody
        | TrafficWebsocket
        | TrafficMessage
        | TrafficExport
        | ApprovalsList
        | ApprovalsShow
        | ApprovalsExplain
        | ApprovalsApprove
        | ApprovalsReject
        | ApprovalsNarrowDiagnostics
        | ApprovalsAsk
        | ApprovalsContext
        | ApprovalsDelegations
        | ApprovalsDelegationCheck
        | ApprovalsDelegationPreview
        | ApprovalsDelegationApply
        | ApprovalsDelegationRevoke
        | ApprovalsReview
        | ApprovalsShare
        | SupportGrants
        | SupportVerify
        | SupportNotices
        | SupportResult
        | SupportReceipts
        | SupportReceipt
        | SupportRecover
        | SupportPreview
        | SupportApply
        | SupportRevoke
        | SupportReport
        | LogsList
        | LogsConnection
        | LogsRequest
        | Observations
        | Diagnose
        | HelperShow
        | HelperDiagnostic
        | HelperPrepare
        | HelperList
        | HelperApprove
        | HelperReject
        | HelperDefer
        | HelperContext
        | HelperRespond
        | ConfigureIdentity
        | ConfigureCommandCentre
        | ConfigureCommanderQr
        | ConfigureCommanderPair
        | ConfigureCommanderDevices
        | ConfigureCommanderRevoke
        | ConfigureConnection
        | ConfigureSupport
        | ConfigureApprovals
        | ConfigureRevokeSupport
        | ConfigureRevokeApprovals
        | ResourcesStream => Owner::Operator,
        CredentialsInit
        | CredentialsRefreshHostTask
        | CredentialsImportClient
        | CredentialsImportCodex
        | CredentialsAdd
        | CredentialsReference
        | CredentialsProvider
        | CredentialsApprove
        | CredentialsUnlock
        | CredentialsLock
        | CredentialsList
        | CredentialsRemove => Owner::Credentials,
        ServicesGenerate | ServicesCheck | ServicesAssessHost | ServicesList | ServicesShow
        | ServicesAuthorize | ServicesAuthorized | ServicesRevoke | ServicesBind
        | ServicesApprovals | ServicesApprove | ServicesGrants | ServicesRevokeGrant => {
            Owner::Services
        }
        PolicyFeedsExampleHagezi
        | PolicyFeedsExampleStevenblack
        | PolicyFeedsConfigure
        | PolicyFeedsStatus
        | PolicyFeedsRefresh
        | PolicyFeedsRollback => Owner::Feeds,
        SignalsConfigure | SignalsStatus | SignalsAssess | SignalsPublish | SignalsKeygenUpdate
        | SignalsSignUpdate => Owner::Signals,
        SshProxy | ConfigCheck | PolicyShow | PolicyCheck | PolicyEvaluate | PolicyApply
        | PolicySetup | PolicyCapabilities | PolicyAssess | PolicyRestore | Init
        | GuestCommandStage => Owner::Builtin,
        TestContext | TestContextDeclare | TestContextCurrent | TestContextClear => Owner::Context,
        CodexPrefetch | CodexImport => Owner::Codex,
        CoordCatchUp
        | CoordSend
        | CoordChat
        | CoordHistory
        | CoordWatch
        | CoordBriefShow
        | CoordBriefSet
        | CoordFederationPeers
        | CoordFederationCredential
        | CoordFederationTrust
        | CoordFederationRevoke
        | CoordFederationMember
        | CoordFederationUnmember
        | CoordFederationHome
        | CoordFederationUnhome
        | CoordFederationBrokerCheck
        | CoordFederationBrokerApply
        | CoordFederationCheck
        | CoordState
        | CoordInventoryAdvertiseCapability
        | CoordInventoryUnadvertiseCapability
        | CoordInventoryAdvertiseResource
        | CoordInventoryUnadvertiseResource
        | CoordStatus
        | CoordStart
        | CoordStop
        | CoordRoomCreate
        | CoordRoomList
        | CoordGrant
        | CoordRevoke
        | CoordDispatchTrigger
        | CoordMattermostCheck
        | CoordMattermostRun
        | CoordWorkPrerequisite
        | CoordWorkResolvePrerequisite
        | CoordWorkRetryPrerequisite
        | CoordWorkCreate
        | CoordWorkImportGithub
        | CoordWorkList
        | CoordWorkShow
        | CoordWorkTimeline
        | CoordWorkRelease
        | CoordWorkComplete
        | CoordWorkReassign
        | CoordWorkCancel
        | CoordWorkAttest
        | CoordWorkAttestations
        | CoordWorkOutputs
        | CoordWorkResolveAction
        | CoordWorkContinue
        | CoordWorkRequestCheck
        | CoordWorkAnswerCheck
        | CoordWorkRaiseChallenge
        | CoordWorkRespondChallenge
        | CoordWorkResolveChallenge
        | CoordWorkRecoverChallengeDeciders
        | CoordWorkReviews
        | CoordWorkSetRequirements
        | CoordWorkSelectReview
        | CoordWorkSelectContext
        | CoordWorkDecideAcceptance
        | CoordTaskPair
        | CoordTaskSessions
        | CoordTaskRevoke
        | CoordTaskList
        | CoordTaskCreate
        | CoordTaskReview
        | CoordTaskRetry
        | CoordTaskNotices
        | CoordRecordsRetain
        | CoordRecordsImport
        | CoordRecordsShow
        | CoordRecordsRecord
        | CoordRecordsReceipt
        | CoordRecordsOperation
        | CoordRecordsList
        | CoordRecordsExport
        | CoordRecordsRebuild
        | CoordSignalList
        | CoordSignalShow
        | CoordSignalCreate
        | CoordSignalResolve => Owner::Coord,
        Demo => Owner::Demo,
        DispatchGenerate | DispatchCheckSite => Owner::Dispatch,
        FactorySetup | FactoryCheck | FactoryApprove | FactoryPrepare | FactoryLogin
        | FactoryRun | FactoryDoctor | FactoryStop | FactorySend | FactoryHistory
        | FactoryReport | FactoryRelease => Owner::Factory,
        CoordCompletionNotes
        | CoordProposalsObserve
        | CoordProposalsList
        | CoordProposalsPending
        | CoordProposalsPresented
        | CoordProposalsOutcome
        | CoordProposalsReconcile => Owner::Proposals,
        Upgrade | UpgradeReleases | UpgradeStatus | UpgradeRollback => Owner::Upgrade,
        GuestKernelAssets | GuestUpgrade | GuestRollback | GuestAcquire | GuestDownload => {
            Owner::Guest
        }
        HostPackageGunzip => Owner::HostPackage,
        InstanceRun | InstanceCleanup | InstanceAssetDigest => Owner::Instance,
        Lab => Owner::Lab,
        HostPrepare
        | HostAllocateIds
        | HostLoadProfile
        | HostLoadNamespaceProfile
        | HostGrantRuntimeAccess
        | HostValidateGuestImport
        | HostArchiveProfileTree
        | HostRemapRootfs => Owner::LinuxHost,
        ProjectCheck | ProjectSchema | ProjectReview | ProjectAdopt | ProjectShow
        | ProjectStatus | ProjectRetire | ProjectRollback | ProjectPrepare | ProjectRun
        | ProjectBrief => Owner::Project,
        CliSpec | CliReference | CliRust | CliInstallHandoff => Owner::Cli,
        JobRun | JobValidate | JobScheduleConfigure | JobScheduleStatus | JobSchedulePause
        | JobScheduleResume => Owner::Jobs,
        TlsCa | TlsUpstream | TlsPassthroughList | TlsPassthroughAdd | TlsPassthroughRemove => {
            Owner::Tls
        }
    }
}
