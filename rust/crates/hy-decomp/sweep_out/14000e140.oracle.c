
void thunk_FUN_1400066f0(LPVOID param_1)

{
  BOOL BVar1;
  DWORD DVar2;
  uint uVar3;
  __acrt_ptd *p_Var4;
  
  if ((param_1 != (LPVOID)0x0) && (BVar1 = HeapFree(DAT_14001b530,0,param_1), BVar1 == 0)) {
    DVar2 = GetLastError();
    uVar3 = FUN_14000650c(DVar2);
    p_Var4 = FUN_14000664c();
    *(uint *)p_Var4 = uVar3;
  }
  return;
}

