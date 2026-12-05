
/* WARNING: Removing unreachable block (ram,0x00014000112b) */

undefined8 FUN_1400010f0(int param_1,longlong param_2)

{
  DWORD DVar1;
  int iVar2;
  HANDLE hProcess;
  uint uVar3;
  code *lpAddress;
  ulonglong uVar4;
  DWORD local_res18 [4];
  
  lpAddress = FUN_140001080;
  if (FUN_140001080 == (code)0xe9) {
    lpAddress = FUN_140001080 + (FUN_140001080 + 5);
  }
  VirtualProtect(lpAddress,5,0x40,local_res18);
  *lpAddress = (code)0xe9;
  *(int *)(lpAddress + 1) = 0x4000101b - (int)lpAddress;
  VirtualProtect(lpAddress,5,local_res18[0],local_res18);
  hProcess = GetCurrentProcess();
  FlushInstructionCache(hProcess,lpAddress,5);
  uVar4 = 0;
  while ((param_1 < 2 || (DVar1 = GetFileAttributesA(*(LPCSTR *)(param_2 + 8)), DVar1 == 0xffffffff)
         )) {
    DAT_14001b5b0 = FUN_140001030();
    FUN_1400010c0(0x14001a000);
    uVar3 = (uint)uVar4;
    FUN_1400010d0(0x14001a000,uVar3 + (int)(uVar4 / 0x96) * -0x96);
    FUN_140001000(0x14001a000);
    FUN_140001090(0x14001b5a0,uVar3);
    iVar2 = FUN_140001080(uVar3);
    DAT_14001b5b0 = iVar2 + DAT_14001b5b0;
    FUN_1400010e0(0x14001a000,(float)(uVar3 & 3) * 0.125 + 0.25);
    Sleep(0x32);
    uVar4 = (ulonglong)(uVar3 + 1);
    if (11999 < (int)(uVar3 + 1)) {
      return 0;
    }
  }
  return 0;
}

