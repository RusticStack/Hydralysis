
/* Library Function - Single Match
    __acrt_free_locale
   
   Libraries: Visual Studio 2017 Release, Visual Studio 2019 Release */

void __acrt_free_locale(longlong param_1)

{
  int *piVar1;
  BOOL BVar2;
  DWORD DVar3;
  uint uVar4;
  __acrt_ptd *p_Var5;
  longlong lVar6;
  undefined8 *puVar7;
  undefined8 *puVar8;
  
  if ((((*(undefined ***)(param_1 + 0xf8) != (undefined **)0x0) &&
       (*(undefined ***)(param_1 + 0xf8) != &PTR_DAT_14001a780)) &&
      (*(int **)(param_1 + 0xe0) != (int *)0x0)) && (**(int **)(param_1 + 0xe0) == 0)) {
    piVar1 = *(int **)(param_1 + 0xf0);
    if ((piVar1 != (int *)0x0) && (*piVar1 == 0)) {
      FUN_1400066f0(piVar1);
      __acrt_locale_free_monetary(*(longlong *)(param_1 + 0xf8));
    }
    piVar1 = *(int **)(param_1 + 0xe8);
    if ((piVar1 != (int *)0x0) && (*piVar1 == 0)) {
      FUN_1400066f0(piVar1);
      __acrt_locale_free_numeric(*(longlong **)(param_1 + 0xf8));
    }
    FUN_1400066f0(*(LPVOID *)(param_1 + 0xe0));
    FUN_1400066f0(*(LPVOID *)(param_1 + 0xf8));
  }
  if ((*(int **)(param_1 + 0x100) != (int *)0x0) && (**(int **)(param_1 + 0x100) == 0)) {
    FUN_1400066f0((LPVOID)(*(longlong *)(param_1 + 0x108) + -0xfe));
    FUN_1400066f0((LPVOID)(*(longlong *)(param_1 + 0x110) + -0x80));
    FUN_1400066f0((LPVOID)(*(longlong *)(param_1 + 0x118) + -0x80));
    FUN_1400066f0(*(LPVOID *)(param_1 + 0x100));
  }
  __acrt_locale_free_lc_time_if_unreferenced(*(undefined ***)(param_1 + 0x120));
  puVar7 = (undefined8 *)(param_1 + 0x128);
  lVar6 = 6;
  puVar8 = (undefined8 *)(param_1 + 0x38);
  do {
    if ((((undefined1 *)puVar8[-2] != &DAT_14001a778) &&
        (piVar1 = (int *)*puVar8, piVar1 != (int *)0x0)) && (*piVar1 == 0)) {
      FUN_1400066f0(piVar1);
      FUN_1400066f0((LPVOID)*puVar7);
    }
    if (((puVar8[-3] != 0) && (piVar1 = (int *)puVar8[-1], piVar1 != (int *)0x0)) && (*piVar1 == 0))
    {
      FUN_1400066f0(piVar1);
    }
    puVar7 = puVar7 + 1;
    puVar8 = puVar8 + 4;
    lVar6 = lVar6 + -1;
  } while (lVar6 != 0);
  if ((param_1 != 0) && (BVar2 = HeapFree(DAT_14001b530,0,(LPVOID)param_1), BVar2 == 0)) {
    DVar3 = GetLastError();
    uVar4 = FUN_14000650c(DVar3);
    p_Var5 = FUN_14000664c();
    *(uint *)p_Var5 = uVar4;
  }
  return;
}

