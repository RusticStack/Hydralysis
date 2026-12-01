
/* WARNING: Removing unreachable block (ram,0x0001400066f5) */
/* WARNING: Removing unreachable block (ram,0x000140006710) */
/* WARNING: Removing unreachable block (ram,0x000140006726) */

void FUN_1400043c0(longlong *param_1,longlong *param_2)

{
  longlong lVar1;
  longlong lVar2;
  char *pcVar3;
  
  if (((char)param_1[1] == '\0') || (*param_1 == 0)) {
    *param_2 = *param_1;
    *(undefined1 *)(param_2 + 1) = 0;
    return;
  }
  lVar1 = -1;
  do {
    lVar2 = lVar1;
    lVar1 = lVar2 + 1;
  } while (*(char *)(*param_1 + 1 + lVar2) != '\0');
  pcVar3 = _malloc_base(lVar2 + 2U);
  if (pcVar3 != (char *)0x0) {
    FUN_140005950(pcVar3,lVar2 + 2U,*param_1);
    *param_2 = (longlong)pcVar3;
    *(undefined1 *)(param_2 + 1) = 1;
  }
  return;
}

