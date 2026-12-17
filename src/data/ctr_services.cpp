#include "data/ctr_services.hpp"

#include <span>

namespace armgame::data {

namespace {

struct CmdEntry {
  uint16_t id;
  const char* name;
};

struct ServiceEntry {
  std::string_view name;
  std::span<const CmdEntry> cmds;
};

// Command IDs verified against 3DBrew / Azahar HLE service tables.

constexpr CmdEntry kSrvCmds[] = {
    {0x0001, "RegisterClient"},       {0x0002, "EnableNotification"},
    {0x0003, "RegisterService"},      {0x0004, "UnregisterService"},
    {0x0005, "GetServiceHandle"},     {0x0006, "RegisterPort"},
    {0x0007, "UnregisterPort"},       {0x0008, "GetPort"},
    {0x0009, "Subscribe"},            {0x000A, "Unsubscribe"},
    {0x000B, "ReceiveNotification"},  {0x000C, "PublishToSubscriber"},
    {0x000D, "PublishAndGetSubscriber"}, {0x000E, "IsServiceRegistered"},
};

constexpr CmdEntry kGspGpuCmds[] = {
    {0x0001, "WriteHWRegs"},          {0x0002, "WriteHWRegsWithMask"},
    {0x0003, "WriteHWRegRepeat"},     {0x0004, "ReadHWRegs"},
    {0x0005, "SetBufferSwap"},        {0x0006, "SetCommandList"},
    {0x0007, "RequestDma"},           {0x0008, "FlushDataCache"},
    {0x0009, "InvalidateDataCache"},  {0x000A, "RegisterInterruptEvents"},
    {0x000B, "SetLcdForceBlack"},     {0x000C, "TriggerCmdReqQueue"},
    {0x000D, "SetDisplayTransfer"},   {0x000E, "SetTextureCopy"},
    {0x000F, "SetMemoryFill"},        {0x0010, "SetAxiConfigQoSMode"},
    {0x0011, "SetPerfLogMode"},       {0x0012, "GetPerfLog"},
    {0x0013, "RegisterInterruptRelayQueue"}, {0x0014, "UnregisterInterruptRelayQueue"},
    {0x0015, "TryAcquireRight"},      {0x0016, "AcquireRight"},
    {0x0017, "ReleaseRight"},         {0x0018, "ImportDisplayCaptureInfo"},
    {0x0019, "SaveVramSysArea"},      {0x001A, "RestoreVramSysArea"},
    {0x001B, "ResetGpuCore"},         {0x001C, "SetLedForceOff"},
    {0x001D, "SetTestCommand"},       {0x001E, "SetInternalPriorities"},
    {0x001F, "StoreDataCache"},
};

constexpr CmdEntry kHidUserCmds[] = {
    {0x0001, "CalibrateTouchScreen"}, {0x0002, "UpdateTouchConfig"},
    {0x000A, "GetIPCHandles"},        {0x000B, "StartAnalogStickCalibration"},
    {0x000E, "GetAnalogStickCalibrateParam"}, {0x0011, "EnableAccelerometer"},
    {0x0012, "DisableAccelerometer"}, {0x0013, "EnableGyroscopeLow"},
    {0x0014, "DisableGyroscopeLow"},  {0x0015, "GetGyroscopeLowRawToDpsCoefficient"},
    {0x0016, "GetGyroscopeLowCalibrateParam"}, {0x0017, "GetSoundVolume"},
};

constexpr CmdEntry kFsUserCmds[] = {
    {0x0401, "Control"},              {0x0801, "Initialize"},
    {0x0802, "OpenFile"},             {0x0803, "OpenFileDirectly"},
    {0x0804, "DeleteFile"},           {0x0805, "RenameFile"},
    {0x0806, "DeleteDirectory"},      {0x0807, "DeleteDirectoryRecursively"},
    {0x0808, "CreateFile"},           {0x0809, "CreateDirectory"},
    {0x080A, "RenameDirectory"},      {0x080B, "OpenDirectory"},
    {0x080C, "OpenArchive"},          {0x080D, "ControlArchive"},
    {0x080E, "CloseArchive"},         {0x080F, "FormatThisUserSaveData"},
    {0x0810, "CreateLegacySystemSaveData"}, {0x0811, "DeleteSystemSaveData"},
    {0x0812, "GetFreeBytes"},         {0x0813, "GetCardType"},
    {0x0814, "GetSdmcArchiveResource"}, {0x0815, "GetNandArchiveResource"},
    {0x0816, "GetSdmcFatfsError"},    {0x0817, "IsSdmcDetected"},
    {0x0818, "IsSdmcWritable"},       {0x0819, "GetSdmcCid"},
    {0x081A, "GetNandCid"},           {0x081B, "GetSdmcSpeedInfo"},
    {0x081C, "GetNandSpeedInfo"},     {0x081D, "GetSdmcLog"},
    {0x081E, "GetNandLog"},           {0x081F, "ClearSdmcLog"},
    {0x0820, "ClearNandLog"},         {0x0821, "CardSlotIsInserted"},
    {0x0822, "CardSlotPowerOn"},      {0x0823, "CardSlotPowerOff"},
    {0x0824, "CardSlotGetCardIFPowerStatus"}, {0x082E, "GetProductInfo"},
    {0x082F, "GetProgramLaunchInfo"}, {0x0831, "CreateSharedExtSaveData"},
    {0x0832, "ReadExtSaveDataIcon"},  {0x0833, "EnumerateExtSaveData"},
    {0x0834, "EnumerateSharedExtSaveData"}, {0x0836, "DeleteSharedExtSaveData"},
    {0x0839, "SendInitializeInfoTo9"}, {0x083A, "GetSpecialContentIndex"},
    {0x083B, "GetLegacyRomHeader"},   {0x083C, "GetLegacyBannerData"},
    {0x083D, "CheckAuthorityToAccessExtSaveData"}, {0x083E, "QueryTotalQuotaSize"},
    {0x083F, "GetExtDataBlockSize"},  {0x0840, "AbnegateAccessRight"},
    {0x0843, "InitializeCtrFileSystem"}, {0x0844, "CreateSeed"},
    {0x0845, "GetFormatInfo"},        {0x0846, "GetLegacyRomHeader2"},
    {0x0847, "FormatCtrCardUserSaveData"}, {0x0848, "GetSdmcCtrRootPath"},
    {0x0849, "GetArchiveResource"},   {0x084A, "ExportIntegrityVerificationSeed"},
    {0x084B, "ImportIntegrityVerificationSeed"}, {0x084C, "FormatSaveData"},
    {0x084D, "GetLegacySubBannerData"}, {0x084E, "UpdateSha256Context"},
    {0x084F, "ReadSpecialFile"},      {0x0850, "GetSpecialFileSize"},
    {0x0851, "CreateExtSaveData"},    {0x0852, "DeleteExtSaveData"},
    {0x0853, "ReadExtSaveDataIcon"},  {0x0854, "GetExtDataBlockSize"},
    {0x0855, "EnumerateExtSaveData"}, {0x0856, "CreateSystemSaveData"},
    {0x0857, "DeleteSystemSaveData"}, {0x085A, "SetArchivePriority"},
    {0x085B, "GetArchivePriority"},   {0x085C, "SetCtrCardLatencyParameter"},
    {0x085D, "SetFsCompatibilityInfo"}, {0x085E, "ResetCardCompatibilityParameter"},
    {0x0860, "EnumerateSystemSaveData"}, {0x0861, "InitializeWithSdkVersion"},
    {0x0862, "SetPriority"},          {0x0863, "GetPriority"},
    {0x0864, "GetNandInfo"},          {0x0865, "SetSaveDataSecureValue"},
    {0x0866, "GetSaveDataSecureValue"}, {0x0867, "ControlSecureSave"},
    {0x0868, "GetMediaType"},         {0x086E, "SetThisSaveDataSecureValue"},
    {0x086F, "GetThisSaveDataSecureValue"}, {0x0875, "SetSaveDataSecureValue"},
    {0x0876, "GetSaveDataSecureValue"},
};

constexpr CmdEntry kDspCmds[] = {
    {0x0001, "RecvData"},             {0x0002, "RecvDataIsReady"},
    {0x0003, "SendData"},             {0x0004, "SendDataIsEmpty"},
    {0x0005, "SendFifoEx"},           {0x0006, "RecvFifoEx"},
    {0x0007, "SetSemaphore"},         {0x0008, "GetSemaphore"},
    {0x0009, "ClearSemaphore"},       {0x000A, "MaskSemaphore"},
    {0x000B, "CheckSemaphoreRequest"}, {0x000C, "ConvertProcessAddressFromDspDram"},
    {0x000D, "WriteProcessPipe"},     {0x000E, "ReadPipe"},
    {0x000F, "GetPipeReadableSize"},  {0x0010, "ReadPipeIfPossible"},
    {0x0011, "LoadComponent"},        {0x0012, "UnloadComponent"},
    {0x0013, "FlushDataCache"},       {0x0014, "InvalidateDCache"},
    {0x0015, "RegisterInterruptEvents"}, {0x0016, "GetSemaphoreEventHandle"},
    {0x0017, "SetSemaphoreMask"},     {0x0018, "GetPhysicalAddress"},
    {0x0019, "GetVirtualAddress"},    {0x001A, "SetIirFilterI2S1_cmd1"},
    {0x001B, "SetIirFilterI2S1_cmd2"}, {0x001C, "SetIirFilterEQ"},
    {0x001D, "ReadMultiEx_SPI2"},     {0x001E, "WriteMultiEx_SPI2"},
    {0x001F, "GetHeadphoneStatus"},   {0x0020, "ForceHeadphoneOut"},
    {0x0021, "GetIsDspOccupied"},
};

constexpr CmdEntry kCfgCmds[] = {
    {0x0001, "GetConfigInfoBlk2"},    {0x0002, "SecureInfoGetRegion"},
    {0x0003, "GenHashConsoleUnique"}, {0x0004, "GetRegionCanadaUSA"},
    {0x0005, "GetSystemModel"},       {0x0006, "GetModelNintendo2DS"},
    {0x0007, "WriteToFirstByteCfgSavegame"}, {0x0008, "TranslateCountryInfo"},
    {0x0009, "GetCountryCodeString"}, {0x000A, "GetCountryCodeID"},
    {0x000B, "IsFangateSupported"},
};

constexpr CmdEntry kAptCmds[] = {
    {0x0001, "GetLockHandle"},        {0x0002, "Initialize"},
    {0x0003, "Enable"},               {0x0004, "Finalize"},
    {0x0005, "GetAppletManInfo"},     {0x0006, "GetAppletInfo"},
    {0x0007, "GetLastSignaledAppletId"}, {0x0008, "CountRegisteredApplet"},
    {0x0009, "IsRegistered"},         {0x000A, "GetAttribute"},
    {0x000B, "InquireNotification"},  {0x000C, "SendParameter"},
    {0x000D, "ReceiveParameter"},     {0x000E, "GlanceParameter"},
    {0x000F, "CancelParameter"},      {0x0013, "GetPreparationState"},
    {0x0014, "SetPreparationState"},  {0x0015, "PrepareToStartApplication"},
    {0x0016, "PreloadLibraryApplet"}, {0x0017, "FinishPreloadingLibraryApplet"},
    {0x0018, "PrepareToStartLibraryApplet"}, {0x0019, "PrepareToStartSystemApplet"},
    {0x001A, "PrepareToStartNewestHomeMenu"}, {0x001B, "StartApplication"},
    {0x001C, "WakeupApplication"},    {0x001D, "CancelApplication"},
    {0x001E, "StartLibraryApplet"},   {0x001F, "StartSystemApplet"},
    {0x0020, "StartNewestHomeMenu"},  {0x0021, "OrderToCloseApplication"},
    {0x0022, "PrepareToCloseApplication"}, {0x0023, "PrepareToJumpToApplication"},
    {0x0024, "JumpToApplication"},    {0x0025, "PrepareToCloseLibraryApplet"},
    {0x0026, "PrepareToCloseSystemApplet"}, {0x0027, "CloseApplication"},
    {0x0028, "CloseLibraryApplet"},   {0x0029, "CloseSystemApplet"},
    {0x002A, "OrderToCloseSystemApplet"}, {0x002B, "PrepareToJumpToHomeMenu"},
    {0x002C, "JumpToHomeMenu"},       {0x002D, "PrepareToLeaveHomeMenu"},
    {0x002E, "LeaveHomeMenu"},        {0x002F, "PrepareToLeaveResidentApplet"},
    {0x0030, "LeaveResidentApplet"},  {0x0031, "PrepareToDoApplicationJump"},
    {0x0032, "DoApplicationJump"},    {0x0033, "GetProgramIdOnApplicationJump"},
    {0x0034, "SendDeliverArg"},       {0x0035, "ReceiveDeliverArg"},
    {0x0036, "LoadSysMenuArg"},       {0x0037, "StoreSysMenuArg"},
    {0x0038, "PreloadResidentApplet"}, {0x0039, "PrepareToStartResidentApplet"},
    {0x003A, "StartResidentApplet"},  {0x003B, "CancelLibraryApplet"},
    {0x003C, "SendDspSleep"},         {0x003D, "SendDspWakeUp"},
    {0x003E, "ReplySleepQuery"},      {0x003F, "ReplySleepNotificationComplete"},
    {0x0040, "SendCaptureBufferInfo"}, {0x0041, "ReceiveCaptureBufferInfo"},
    {0x0042, "SleepSystem"},          {0x0043, "NotifyToWait"},
    {0x0044, "GetSharedFont"},        {0x0045, "GetWirelessRebootInfo"},
    {0x0046, "Wrap"},                 {0x0047, "Unwrap"},
    {0x0048, "GetProgramInfo"},       {0x0049, "Reboot"},
    {0x004A, "GetCaptureInfo"},       {0x004B, "AppletUtility"},
    {0x004C, "SetFatalErrDispMode"},  {0x004D, "GetAppletProgramInfo"},
    {0x004E, "HardwareResetAsync"},   {0x004F, "SetAppCpuTimeLimit"},
    {0x0050, "GetAppCpuTimeLimit"},   {0x0051, "GetStartupArgument"},
    {0x0052, "Wrap1"},                {0x0053, "Unwrap1"},
    {0x0055, "SetScreenCapturePostPermission"}, {0x0056, "GetScreenCapturePostPermission"},
    {0x0057, "WakeupApplication2"},   {0x0058, "GetProgramId"},
    {0x0101, "GetTargetPlatform"},    {0x0102, "CheckNew3DS"},
    {0x0103, "GetApplicationRunningMode"}, {0x0104, "IsStandardMemoryLayout"},
    {0x0105, "IsTitleAllowed"},
};

constexpr CmdEntry kAmAppCmds[] = {
    {0x1001, "GetDLCContentInfoCount"}, {0x1002, "FindDLCContentInfos"},
    {0x1003, "ListDLCContentInfos"},  {0x1004, "DeleteContents"},
    {0x1005, "GetDLCTitleInfos"},     {0x1006, "GetNumDataTitleTickets"},
    {0x1007, "ListDataTitleTicketInfos"}, {0x1008, "GetItemRights"},
    {0x1009, "IsDataTitleInUse"},     {0x100A, "IsExternalTitleDatabaseInitialized"},
    {0x100B, "GetNumExistingContentInfos"}, {0x100C, "ListExistingContentInfos"},
    {0x100D, "GetPatchTitleInfos"},
};

constexpr CmdEntry kLdrRoCmds[] = {
    {0x0001, "Initialize"},           {0x0002, "LoadCRR"},
    {0x0003, "UnloadCRR"},            {0x0004, "LoadCRO"},
    {0x0005, "UnloadCRO"},            {0x0006, "LinkCRO"},
    {0x0007, "UnlinkCRO"},            {0x0008, "Shutdown"},
    {0x0009, "LoadCRO_New"},
};

constexpr CmdEntry kNdmCmds[] = {
    {0x0001, "EnterExclusiveState"},  {0x0002, "LeaveExclusiveState"},
    {0x0003, "QueryExclusiveMode"},   {0x0004, "LockState"},
    {0x0005, "UnlockState"},          {0x0006, "SuspendDaemons"},
    {0x0007, "ResumeDaemons"},        {0x0008, "SuspendScheduler"},
    {0x0009, "ResumeScheduler"},      {0x000A, "GetCurrentState"},
    {0x000B, "GetTargetState"},       {0x000D, "QueryStatus"},
    {0x000E, "GetDaemonDisableCount"}, {0x000F, "GetSchedulerDisableCount"},
    {0x0010, "SetScanInterval"},      {0x0011, "GetScanInterval"},
    {0x0012, "SetRetryInterval"},     {0x0013, "GetRetryInterval"},
    {0x0014, "OverrideDefaultDaemons"}, {0x0015, "ResetDefaultDaemons"},
    {0x0016, "GetDefaultDaemons"},    {0x0017, "ClearHalfAwakeMacFilter"},
};

constexpr CmdEntry kAcCmds[] = {
    {0x0001, "CreateDefaultConfig"},  {0x0004, "ConnectAsync"},
    {0x0005, "GetConnectResult"},     {0x0007, "CancelConnectAsync"},
    {0x0008, "CloseAsync"},           {0x0009, "GetCloseResult"},
    {0x000A, "GetLastErrorCode"},     {0x000C, "GetStatus"},
    {0x000D, "GetWifiStatus"},        {0x000E, "GetCurrentAPInfo"},
    {0x0010, "GetCurrentNZoneInfo"},  {0x0011, "GetNZoneApNumService"},
    {0x001D, "ScanAPs"},              {0x0024, "AddDenyApType"},
    {0x0027, "GetInfraPriority"},     {0x002D, "SetRequestEulaVersion"},
    {0x002F, "GetNZoneBeaconNotFoundEvent"}, {0x0030, "RegisterDisconnectEvent"},
    {0x0036, "GetConnectingProxyEnable"}, {0x003C, "GetAPSSIDList"},
    {0x003E, "IsConnected"},          {0x0040, "SetClientVersion"},
};

constexpr CmdEntry kSocCmds[] = {
    {0x0001, "InitializeSockets"},    {0x0002, "Socket"},
    {0x0003, "Listen"},               {0x0004, "Accept"},
    {0x0005, "Bind"},                 {0x0006, "Connect"},
    {0x0007, "RecvFromOther"},        {0x0008, "RecvFrom"},
    {0x0009, "SendToOther"},          {0x000A, "SendTo"},
    {0x000B, "Close"},                {0x000C, "Shutdown"},
    {0x000D, "GetHostByName"},        {0x000E, "GetHostByAddr"},
    {0x000F, "GetAddrInfo"},          {0x0010, "GetNameInfo"},
    {0x0011, "GetSockOpt"},           {0x0012, "SetSockOpt"},
    {0x0013, "Fcntl"},                {0x0014, "Poll"},
    {0x0015, "SockAtMark"},           {0x0016, "GetHostId"},
    {0x0017, "GetSockName"},          {0x0018, "GetPeerName"},
    {0x0019, "ShutdownSockets"},      {0x001A, "GetNetworkOpt"},
    {0x001B, "ICMPSocket"},           {0x001C, "ICMPPing"},
    {0x001D, "ICMPCancel"},           {0x001E, "ICMPClose"},
    {0x001F, "GetResolverInfo"},      {0x0020, "SendToMultiple"},
    {0x0021, "CloseSockets"},         {0x0023, "AddGlobalSocket"},
};

constexpr CmdEntry kBossCmds[] = {
    {0x0001, "InitializeSession"},    {0x0002, "SetStorageInfo"},
    {0x0003, "UnregisterStorage"},    {0x0004, "GetStorageInfo"},
    {0x0005, "RegisterPrivateRootCa"}, {0x0006, "RegisterPrivateClientCert"},
    {0x0007, "GetNewArrivalFlag"},    {0x0008, "RegisterNewArrivalEvent"},
    {0x0009, "SetOptoutFlag"},        {0x000A, "GetOptoutFlag"},
    {0x000B, "RegisterTask"},         {0x000C, "UnregisterTask"},
    {0x000D, "ReconfigureTask"},      {0x000E, "GetTaskIdList"},
    {0x000F, "GetStepIdList"},        {0x0010, "GetNsDataIdList"},
    {0x0011, "GetNsDataIdList1"},     {0x0012, "GetNsDataIdList2"},
    {0x0013, "GetNsDataIdList3"},     {0x0014, "SendProperty"},
    {0x0015, "SendPropertyHandle"},   {0x0016, "ReceiveProperty"},
    {0x0017, "UpdateTaskInterval"},   {0x0018, "UpdateTaskCount"},
    {0x0019, "GetTaskInterval"},      {0x001A, "GetTaskCount"},
    {0x001B, "GetTaskServiceStatus"}, {0x001C, "StartTask"},
    {0x001D, "StartTaskImmediate"},   {0x001E, "CancelTask"},
    {0x001F, "GetTaskFinishHandle"},  {0x0020, "GetTaskState"},
    {0x0021, "GetTaskResult"},        {0x0022, "GetTaskCommErrorCode"},
    {0x0023, "GetTaskStatus"},        {0x0024, "GetTaskError"},
    {0x0025, "GetTaskInfo"},          {0x0026, "DeleteNsData"},
    {0x0027, "GetNsDataHeaderInfo"},  {0x0028, "ReadNsData"},
    {0x0029, "SetNsDataAdditionalInfo"}, {0x002A, "GetNsDataAdditionalInfo"},
    {0x002B, "SetNsDataNewFlag"},     {0x002C, "GetNsDataNewFlag"},
    {0x002D, "GetNsDataLastUpdate"},  {0x002E, "GetErrorCode"},
    {0x002F, "RegisterStorageEntry"}, {0x0030, "GetStorageEntryInfo"},
    {0x0031, "SetStorageOption"},     {0x0032, "GetStorageOption"},
    {0x0033, "StartBgImmediate"},     {0x0034, "GetTaskProperty0"},
    {0x0035, "RegisterImmediateTask"}, {0x0036, "SetTaskQuery"},
    {0x0037, "GetTaskQuery"},
};

constexpr CmdEntry kFrdCmds[] = {
    {0x0001, "HasLoggedIn"},          {0x0002, "IsOnline"},
    {0x0003, "Login"},                {0x0004, "Logout"},
    {0x0005, "GetMyFriendKey"},       {0x0006, "GetMyPreference"},
    {0x0007, "GetMyProfile"},         {0x0008, "GetMyPresence"},
    {0x0009, "GetMyScreenName"},      {0x000A, "GetMyMii"},
    {0x000B, "GetMyLocalAccountId"},  {0x000C, "GetMyPlayingGame"},
    {0x000D, "GetMyFavoriteGame"},    {0x000E, "GetMyNcPrincipalId"},
    {0x000F, "GetMyComment"},         {0x0010, "GetMyPassword"},
    {0x0011, "GetFriendKeyList"},     {0x0012, "GetFriendPresence"},
    {0x0013, "GetFriendScreenName"},  {0x0014, "GetFriendMii"},
    {0x0015, "GetFriendProfile"},     {0x0016, "GetFriendRelationship"},
    {0x0017, "GetFriendAttributeFlags"}, {0x0018, "GetFriendPlayingGame"},
    {0x0019, "GetFriendFavoriteGame"}, {0x001A, "GetFriendInfo"},
    {0x001B, "IsIncludedInFriendList"}, {0x001C, "UnscrambleLocalFriendCode"},
    {0x001D, "UpdateGameModeDescription"}, {0x001E, "UpdateGameMode"},
    {0x001F, "SendInvitation"},       {0x0020, "AttachToEventNotification"},
    {0x0021, "SetNotificationMask"},  {0x0022, "GetEventNotification"},
    {0x0023, "GetLastResponseResult"}, {0x0024, "PrincipalIdToFriendCode"},
    {0x0025, "FriendCodeToPrincipalId"}, {0x0026, "IsValidFriendCode"},
    {0x0027, "ResultToErrorCode"},    {0x0028, "RequestGameAuthentication"},
    {0x0029, "GetGameAuthenticationData"}, {0x002A, "RequestServiceLocator"},
    {0x002B, "GetServiceLocatorData"}, {0x002C, "DetectNatProperties"},
    {0x002D, "GetNatProperties"},     {0x002E, "GetServerTimeInterval"},
    {0x002F, "AllowHalfAwake"},       {0x0030, "GetServerTypes"},
    {0x0031, "GetFriendComment"},     {0x0032, "SetClientSdkVersion"},
    {0x0033, "GetMyApproachContext"}, {0x0034, "AddFriendWithApproach"},
    {0x0035, "DecryptApproachContext"},
};

constexpr CmdEntry kCecdCmds[] = {
    {0x0001, "Open"},                 {0x0002, "Read"},
    {0x0003, "ReadMessage"},          {0x0004, "ReadMessageWithHMAC"},
    {0x0005, "Write"},                {0x0006, "WriteMessage"},
    {0x0007, "WriteMessageWithHMAC"}, {0x0008, "Delete"},
    {0x0009, "SetData"},              {0x000A, "ReadData"},
    {0x000B, "Start"},                {0x000C, "Stop"},
    {0x000D, "GetCecInfoBuffer"},     {0x000E, "GetCecdState"},
    {0x000F, "GetCecInfoEventHandle"}, {0x0010, "GetChangeStateEventHandle"},
    {0x0011, "OpenAndWrite"},         {0x0012, "OpenAndRead"},
    {0x001E, "GetEventLog"},          {0x001F, "GetEventLogStart"},
};

constexpr CmdEntry kPtmCmds[] = {
    {0x0001, "RegisterAlarmClient"},  {0x0002, "SetRtcAlarm"},
    {0x0003, "GetRtcAlarm"},          {0x0004, "CancelRtcAlarm"},
    {0x0005, "GetAdapterState"},      {0x0006, "GetShellState"},
    {0x0007, "GetBatteryLevel"},      {0x0008, "GetBatteryChargeState"},
    {0x0009, "GetPedometerState"},    {0x000A, "GetStepHistoryEntry"},
    {0x000B, "GetStepHistory"},       {0x000C, "GetTotalStepCount"},
    {0x000D, "SetPedometerRecordingMode"}, {0x000E, "GetPedometerRecordingMode"},
    {0x000F, "GetStepHistoryAll"},
};

constexpr CmdEntry kPtmSysmCmds[] = {
    {0x0001, "RegisterAlarmClient"},  {0x0002, "SetRtcAlarm"},
    {0x0003, "GetRtcAlarm"},          {0x0004, "CancelRtcAlarm"},
    {0x0005, "GetAdapterState"},      {0x0006, "GetShellState"},
    {0x0007, "GetBatteryLevel"},      {0x0008, "GetBatteryChargeState"},
    {0x0009, "GetPedometerState"},    {0x000A, "GetStepHistoryEntry"},
    {0x000B, "GetStepHistory"},       {0x000C, "GetTotalStepCount"},
    {0x000D, "SetPedometerRecordingMode"}, {0x000E, "GetPedometerRecordingMode"},
    {0x000F, "GetStepHistoryAll"},    {0x0401, "SetRtcAlarmEx"},
    {0x0402, "ReplySleepQuery"},      {0x0403, "NotifySleepPreparationComplete"},
    {0x0404, "SetWakeupTrigger"},     {0x0405, "GetAwakeReason"},
    {0x0406, "RequestSleep"},         {0x0407, "ShutdownAsync"},
    {0x0408, "Awake"},                {0x0409, "RebootAsync"},
    {0x040A, "CheckNew3DS"},          {0x0801, "SetInfoLEDPattern"},
    {0x0802, "SetInfoLEDPatternHeader"}, {0x0803, "GetInfoLEDStatus"},
    {0x0804, "SetBatteryEmptyLEDPattern"}, {0x0805, "ClearStepHistory"},
    {0x0806, "SetStepHistory"},       {0x0807, "GetPlayHistory"},
    {0x0808, "GetPlayHistoryStart"},  {0x0809, "GetPlayHistoryLength"},
    {0x080A, "ClearPlayHistory"},     {0x080B, "CalcPlayHistoryStart"},
    {0x080C, "SetUserTime"},          {0x080D, "InvalidateSystemTime"},
    {0x080E, "NotifyPlayEvent"},      {0x080F, "GetSoftwareClosedFlag"},
    {0x0810, "ClearSoftwareClosedFlag"}, {0x0811, "GetShellState"},
    {0x0812, "IsShutdownByBatteryEmpty"}, {0x0813, "FormatSavedata"},
    {0x0814, "GetLegacyJumpProhibitedFlag"}, {0x0818, "ConfigureNew3DSCPU"},
};

constexpr ServiceEntry kServices[] = {
    {"srv:", kSrvCmds},       {"gsp::Gpu", kGspGpuCmds}, {"hid:USER", kHidUserCmds},
    {"fs:USER", kFsUserCmds}, {"dsp::DSP", kDspCmds},    {"cfg:u", kCfgCmds},
    {"cfg:s", kCfgCmds},      {"cfg:i", kCfgCmds},       {"apt:U", kAptCmds},
    {"apt:S", kAptCmds},      {"apt:A", kAptCmds},       {"am:app", kAmAppCmds},
    {"ldr:ro", kLdrRoCmds},   {"ndm:u", kNdmCmds},       {"ac:u", kAcCmds},
    {"ac:i", kAcCmds},        {"soc:U", kSocCmds},       {"boss:U", kBossCmds},
    {"boss:P", kBossCmds},    {"frd:u", kFrdCmds},       {"frd:a", kFrdCmds},
    {"cecd:u", kCecdCmds},    {"cecd:s", kCecdCmds},     {"ptm:u", kPtmCmds},
    {"ptm:s", kPtmSysmCmds},  {"ptm:sysm", kPtmSysmCmds},
};

} // namespace

const char* lookup_ctr_ipc_command(std::string_view service, uint16_t cmd_id) {
  for (const auto& svc : kServices) {
    if (svc.name == service) {
      for (const auto& cmd : svc.cmds) {
        if (cmd.id == cmd_id) return cmd.name;
      }
      return nullptr;
    }
  }
  return nullptr;
}

} // namespace armgame::data
