
/* Library Function - Single Match
    __acrt_lowio_ensure_fh_exists
   
   Library: Visual Studio 2019 Release */

longlong __acrt_lowio_ensure_fh_exists(uint param_1)

{
  int iVar1;
  __acrt_ptd *p_Var2;
  ulonglong uVar3;
  undefined8 *puVar4;
  longlong lVar5;
  uint uVar6;
  
  if (param_1 < 0x2000) {
    uVar6 = 0;
    __acrt_lock(7);
    lVar5 = 0;
    iVar1 = DAT_14001b460;
    while (iVar1 <= (int)param_1) {
      if ((&DAT_14001b060)[lVar5] == 0) {
        puVar4 = __acrt_lowio_create_handle_array();
        (&DAT_14001b060)[lVar5] = puVar4;
        if (puVar4 == (undefined8 *)0x0) {
          uVar6 = 0xc;
          break;
        }
        iVar1 = DAT_14001b460 + 0x40;
        DAT_14001b460 = iVar1;
      }
      lVar5 = lVar5 + 1;
    }
    __acrt_unlock(7);
    uVar3 = (ulonglong)uVar6;
  }
  else {
    p_Var2 = FUN_14000664c();
    *(undefined4 *)p_Var2 = 9;
    FUN_1400064a4();
    uVar3 = 9;
  }
  return uVar3;
}

