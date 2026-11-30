
/* WARNING: Removing unreachable block (ram,0x0001400066f5) */
/* WARNING: Removing unreachable block (ram,0x000140006710) */
/* WARNING: Removing unreachable block (ram,0x000140006726) */

void FUN_1400043c0(longlong *param_1,longlong *param_2)

{
  longlong lVar1;
  longlong lVar2;
  
  if (((char)param_1[1] == 0) || (*param_1 == 0)) {
    *param_2 = *param_1;
    *(undefined *)(param_2 + 1) = 0;
    return;
  }
  lVar2 = -1;
  do {
    lVar1 = lVar2;
    lVar2 = lVar1 + 1;
  } while (*(char *)(*param_1 + 1 + lVar1) != 0);
  lVar2 = _malloc_base();
  if (lVar2 != 0) {
    FUN_140005950(lVar2,lVar1 + 2,*param_1);
    *param_2 = lVar2;
    *(undefined *)(param_2 + 1) = 1;
  }
  return;
}

