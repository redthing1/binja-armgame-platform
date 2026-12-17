#include "data/ctr_services.hpp"

#include <algorithm>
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

constexpr CmdEntry kSrvCmds[] = {
    {0x0001, "RegisterClient"},     {0x0002, "EnableNotification"},
    {0x0003, "RegisterService"},    {0x0004, "UnregisterService"},
    {0x0005, "GetServiceHandle"},   {0x0006, "RegisterPort"},
    {0x0007, "UnregisterPort"},     {0x0008, "GetPort"},
    {0x0009, "Subscribe"},          {0x000A, "Unsubscribe"},
    {0x000B, "ReceiveNotification"},{0x000C, "PublishToSubscriber"},
    {0x000D, "PublishAndGetSubscriber"}, {0x000E, "IsServiceRegistered"},
};

constexpr CmdEntry kGspGpuCmds[] = {
    {0x0001, "WriteHWRegs"},        {0x0002, "WriteHWRegsWithMask"},
    {0x0003, "WriteHWRegRepeat"},   {0x0004, "ReadHWRegs"},
    {0x0005, "SetBufferSwap"},      {0x0006, "SetCommandList"},
    {0x0007, "RequestDma"},         {0x0008, "FlushDataCache"},
    {0x0009, "InvalidateDataCache"},{0x000A, "RegisterInterruptEvents"},
    {0x000B, "SetLcdForceBlack"},   {0x000C, "TriggerCmdReqQueue"},
    {0x000D, "SetDisplayTransfer"}, {0x000E, "SetTextureCopy"},
    {0x000F, "SetMemoryFill"},      {0x0010, "SetAxiConfigQoSMode"},
    {0x0011, "SetPerfLogMode"},     {0x0012, "GetPerfLog"},
    {0x0013, "RegisterInterruptRelayQueue"}, {0x0014, "UnregisterInterruptRelayQueue"},
    {0x0015, "TryAcquireRight"},    {0x0016, "AcquireRight"},
    {0x0017, "ReleaseRight"},       {0x0018, "ImportDisplayCaptureInfo"},
    {0x0019, "SaveVramSysArea"},    {0x001A, "RestoreVramSysArea"},
    {0x001B, "ResetGpuCore"},       {0x001C, "SetLedForceOff"},
    {0x001D, "SetTestGeneration"},  {0x001E, "SetInternalPriorities"},
};

constexpr CmdEntry kHidUserCmds[] = {
    {0x000A, "GetIPCHandles"},       {0x000B, "StartAnalogStickCalibration"},
    {0x000E, "GetAnalogStickCalibrateParam"}, {0x0011, "EnableAccelerometer"},
    {0x0012, "DisableAccelerometer"},{0x0013, "EnableGyroscopeLow"},
    {0x0014, "DisableGyroscopeLow"}, {0x0015, "GetGyroscopeLowRawToDpsCoefficient"},
    {0x0016, "GetGyroscopeLowCalibrateParam"}, {0x0017, "GetSoundVolume"},
};

constexpr CmdEntry kFsUserCmds[] = {
    {0x0801, "Initialize"},         {0x0802, "OpenFile"},
    {0x0803, "OpenFileDirectly"},   {0x0804, "DeleteFile"},
    {0x0805, "RenameFile"},         {0x0806, "DeleteDirectory"},
    {0x0807, "DeleteDirectoryRecursively"}, {0x0808, "CreateFile"},
    {0x0809, "CreateDirectory"},    {0x080A, "RenameDirectory"},
    {0x080B, "OpenDirectory"},      {0x080C, "OpenArchive"},
    {0x080D, "ControlArchive"},     {0x080E, "CloseArchive"},
    {0x080F, "FormatThisUserSaveData"}, {0x0810, "CreateSystemSaveData"},
    {0x0811, "DeleteSystemSaveData"}, {0x0812, "GetFreeBytes"},
    {0x0813, "GetCardType"},        {0x0814, "GetSdmcArchiveResource"},
    {0x0815, "GetNandArchiveResource"}, {0x0816, "GetSdmcFatfsError"},
    {0x0817, "IsSdmcDetected"},     {0x0818, "IsSdmcWritable"},
    {0x0819, "GetSdmcCid"},         {0x081A, "GetNandCid"},
    {0x081B, "GetSdmcSpeedInfo"},   {0x081C, "GetNandSpeedInfo"},
    {0x081D, "GetSdmcLog"},         {0x081E, "GetNandLog"},
    {0x0821, "CardSlotIsInserted"}, {0x0822, "CardSlotPowerOn"},
    {0x0823, "CardSlotPowerOff"},   {0x0824, "CardSlotGetCardIFPowerStatus"},
    {0x0845, "GetFormatInfo"},      {0x0849, "GetArchiveResource"},
    {0x084A, "ExportIntegrityVerificationSeed"}, {0x084B, "ImportIntegrityVerificationSeed"},
    {0x084C, "FormatSaveData"},     {0x084D, "GetLegacySubBannerDataSize"},
    {0x0851, "CreateExtSaveData"},  {0x0852, "DeleteExtSaveData"},
    {0x0853, "ReadExtSaveDataIcon"},{0x0854, "GetExtDataBlockSize"},
    {0x0855, "EnumerateExtSaveData"}, {0x0856, "CreateSystemSaveData2"},
    {0x0857, "DeleteSystemSaveData2"}, {0x0861, "InitializeWithSdkVersion"},
    {0x0862, "SetPriority"},        {0x0863, "GetPriority"},
    {0x0864, "GetArchiveResource2"},{0x0875, "CreateLegacySystemSaveData"},
};

constexpr CmdEntry kDspCmds[] = {
    {0x0001, "RecvData"},           {0x0002, "RecvDataIsReady"},
    {0x0003, "SendData"},           {0x0004, "SendDataIsEmpty"},
    {0x0005, "SendFifoEx"},         {0x0006, "RecvFifoEx"},
    {0x0007, "WriteReg0x10"},       {0x0008, "GetSemaphore"},
    {0x0009, "ClearSemaphore"},     {0x000A, "MaskSemaphore"},
    {0x000B, "SetSemaphoreMask"},   {0x000C, "ConvertProcessAddressFromDspDram"},
    {0x000D, "WriteProcessPipe"},   {0x000E, "ReadPipe"},
    {0x000F, "GetPipeReadableSize"},{0x0010, "ReadPipeIfPossible"},
    {0x0011, "LoadComponent"},      {0x0012, "UnloadComponent"},
    {0x0013, "FlushDataCache"},     {0x0014, "InvalidateDataCache"},
    {0x0015, "RegisterInterruptEvents"}, {0x0016, "GetSemaphoreEventHandle"},
    {0x0017, "SetSemaphore"},       {0x0018, "GetHeadphoneStatus"},
    {0x0019, "ForceHeadphoneOut"},  {0x001F, "GetHeadphoneStatusEx"},
};

constexpr CmdEntry kCfgCmds[] = {
    {0x0001, "GetConfigInfoBlk2"},  {0x0002, "SecureInfoGetRegion"},
    {0x0003, "GenHashConsoleUnique"}, {0x0004, "GetRegionCanadaUSA"},
    {0x0005, "GetSystemModel"},     {0x0006, "GetModelNintendo2DS"},
    {0x0007, "WriteToFirstByteCfgSavegame"}, {0x0008, "TranslateCountryInfo"},
    {0x0009, "GetCountryCodeString"}, {0x000A, "GetCountryCodeID"},
    {0x000B, "IsFangateSupported"},
};

constexpr CmdEntry kAptCmds[] = {
    {0x0001, "GetLockHandle"},      {0x0002, "Initialize"},
    {0x0003, "Enable"},             {0x0004, "Finalize"},
    {0x0005, "GetAppletManInfo"},   {0x0006, "GetAppletInfo"},
    {0x0007, "GetLastSignaledAppletId"}, {0x0008, "CountRegisteredApplet"},
    {0x0009, "IsRegistered"},       {0x000A, "GetAttribute"},
    {0x000B, "InquireNotification"},{0x000C, "SendParameter"},
    {0x000D, "ReceiveParameter"},   {0x000E, "GlanceParameter"},
    {0x000F, "CancelParameter"},    {0x0015, "PrepareToStartApplication"},
    {0x0016, "PreloadLibraryApplet"}, {0x0017, "FinishPreloadingLibraryApplet"},
    {0x0018, "PrepareToStartLibraryApplet"}, {0x0019, "PrepareToStartSystemApplet"},
    {0x001A, "PrepareToStartNewestHomeMenu"}, {0x001B, "StartApplication"},
    {0x001C, "WakeupApplication"},  {0x001D, "CancelApplication"},
    {0x001E, "StartLibraryApplet"}, {0x001F, "StartSystemApplet"},
    {0x0027, "PrepareToCloseApplication"}, {0x0028, "PrepareToCloseLibraryApplet"},
    {0x0029, "PrepareToCloseSystemApplet"}, {0x002A, "CloseApplication"},
    {0x002B, "CloseLibraryApplet"}, {0x002C, "CloseSystemApplet"},
    {0x003B, "NotifyToWait"},       {0x003C, "GetSharedFont"},
    {0x003D, "GetWirelessRebootInfo"}, {0x003E, "Wrap"},
    {0x003F, "Unwrap"},             {0x0043, "ReceiveDeliverArg"},
    {0x0044, "ReceiveCaptureBufferInfo"}, {0x004B, "AppletUtility"},
    {0x004F, "SetAppCpuTimeLimit"}, {0x0050, "GetAppCpuTimeLimit"},
    {0x0055, "CheckNew3DSApp"},     {0x0056, "CheckNew3DS"},
};

constexpr CmdEntry kAmAppCmds[] = {
    {0x1001, "GetDLCContentInfoCount"}, {0x1002, "FindDLCContentInfos"},
    {0x1003, "ListDLCContentInfos"}, {0x1004, "DeleteContents"},
    {0x1005, "GetDataTitleMetadata"}, {0x1006, "ListDataTitleTicketInfos"},
    {0x1007, "GetItemRights"},      {0x1008, "IsBluetoothEnabled"},
    {0x1009, "ListContentInfos"},   {0x100A, "DeleteTicket"},
};

constexpr CmdEntry kLdrRoCmds[] = {
    {0x0001, "Initialize"},         {0x0002, "LoadCRR"},
    {0x0003, "UnloadCRR"},          {0x0004, "LoadCRO"},
    {0x0005, "UnloadCRO"},          {0x0006, "LinkCRO"},
    {0x0007, "UnlinkCRO"},          {0x0008, "Shutdown"},
    {0x0009, "LoadCRO_New"},
};

constexpr CmdEntry kNdmCmds[] = {
    {0x0001, "EnterExclusiveState"}, {0x0002, "LeaveExclusiveState"},
    {0x0003, "QueryExclusiveMode"}, {0x0004, "LockState"},
    {0x0005, "UnlockState"},        {0x0006, "SuspendDaemons"},
    {0x0007, "ResumeDaemons"},      {0x0008, "SuspendScheduler"},
    {0x0009, "ResumeScheduler"},    {0x000D, "QueryStatus"},
    {0x0014, "OverrideDefaultDaemons"}, {0x0015, "ResetDefaultDaemons"},
    {0x0016, "GetDefaultDaemons"},  {0x0017, "ClearHalfAwakeMacFilter"},
};

constexpr CmdEntry kAcCmds[] = {
    {0x0001, "CreateDefaultConfig"}, {0x0004, "ConnectAsync"},
    {0x0005, "GetConnectResult"},   {0x0008, "CloseAsync"},
    {0x0009, "GetCloseResult"},     {0x000A, "GetLastErrorCode"},
    {0x000C, "GetStatus"},          {0x000D, "GetWifiStatus"},
    {0x0027, "GetProxyEnable"},     {0x002D, "GetConnectingInfraPriority"},
    {0x0030, "GetInfraPriority"},   {0x003E, "IsConnected"},
};

constexpr CmdEntry kSocCmds[] = {
    {0x0001, "InitializeSockets"},  {0x0002, "Socket"},
    {0x0003, "Listen"},             {0x0004, "Accept"},
    {0x0005, "Bind"},               {0x0006, "Connect"},
    {0x0007, "RecvFromOther"},      {0x0008, "RecvFrom"},
    {0x0009, "SendToOther"},        {0x000A, "SendTo"},
    {0x000B, "Close"},              {0x000C, "Shutdown"},
    {0x000D, "GetHostByName"},      {0x000E, "GetHostByAddr"},
    {0x000F, "GetAddrInfo"},        {0x0010, "GetNameInfo"},
    {0x0011, "GetSockOpt"},         {0x0012, "SetSockOpt"},
    {0x0013, "Fcntl"},              {0x0014, "Poll"},
    {0x0015, "SockAtMark"},         {0x0016, "GetHostId"},
    {0x0017, "GetSockName"},        {0x0018, "GetPeerName"},
    {0x0019, "ShutdownSockets"},    {0x001A, "GetNetworkOpt"},
};

constexpr CmdEntry kBossCmds[] = {
    {0x0001, "InitializeSession"},  {0x0002, "SetStorageInfo"},
    {0x0003, "UnregisterStorage"},  {0x0004, "GetStorageInfo"},
    {0x0009, "RegisterTask"},       {0x000A, "UnregisterTask"},
    {0x000B, "ReconfigureTask"},    {0x000C, "GetTaskIdList"},
    {0x000D, "GetStepIdList"},      {0x000E, "GetNsDataIdList"},
    {0x0016, "StartTask"},          {0x0017, "StartTaskImmediate"},
    {0x0018, "CancelTask"},         {0x001B, "GetTaskState"},
    {0x0020, "GetTaskError"},       {0x0025, "GetNsDataHeaderInfo"},
    {0x0026, "ReadNsData"},         {0x0029, "SetNsDataAdditionalInfo"},
    {0x002B, "GetNsDataLastUpdated"}, {0x002E, "RegisterNewArrivalEvent"},
};

constexpr CmdEntry kFrdCmds[] = {
    {0x0001, "HasLoggedIn"},        {0x0002, "IsOnline"},
    {0x0003, "Login"},              {0x0004, "Logout"},
    {0x0005, "GetMyFriendKey"},     {0x0006, "GetMyPreference"},
    {0x0007, "GetMyProfile"},       {0x0008, "GetMyPresence"},
    {0x0009, "GetMyScreenName"},    {0x000A, "GetMyMii"},
    {0x0011, "GetFriendKeyList"},   {0x0012, "GetFriendPresence"},
    {0x0015, "GetFriendProfile"},   {0x0018, "GetFriendAttributeFlags"},
    {0x001C, "UpdateGameModeDescription"}, {0x0020, "AttachToEventNotification"},
    {0x0021, "SetNotificationMask"},{0x0022, "GetEventNotification"},
    {0x0023, "GetLastResponseResult"}, {0x0024, "PrincipalIdToFriendCode"},
    {0x0025, "FriendCodeToPrincipalId"}, {0x0026, "IsValidFriendCode"},
    {0x002C, "SetClientSdkVersion"},
};

constexpr CmdEntry kCecdCmds[] = {
    {0x0001, "Open"},               {0x0002, "Read"},
    {0x0003, "ReadMessage"},        {0x0004, "ReadMessageWithHMAC"},
    {0x0005, "Write"},              {0x0006, "WriteMessage"},
    {0x0007, "WriteMessageWithHMAC"}, {0x0008, "Delete"},
    {0x000A, "GetSystemInfo"},      {0x000B, "RunCommand"},
    {0x000C, "RunCommandAlt"},      {0x000E, "GetCecStateAbbreviated"},
    {0x000F, "GetCecInfoEventHandle"}, {0x0010, "GetChangeStateEventHandle"},
    {0x0011, "OpenAndWrite"},       {0x0012, "OpenAndRead"},
};

constexpr CmdEntry kPtmCmds[] = {
    {0x0001, "RegisterAlarmClient"},{0x0002, "SetRtcAlarm"},
    {0x0005, "GetAdapterState"},    {0x0006, "GetShellState"},
    {0x0007, "GetBatteryLevel"},    {0x0008, "GetBatteryChargeState"},
    {0x0009, "GetPedometerState"},  {0x000B, "GetStepHistory"},
    {0x000C, "GetTotalStepCount"},  {0x000F, "ConfigureNew3DSCPU"},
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
    {"ptm:s", kPtmCmds},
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
