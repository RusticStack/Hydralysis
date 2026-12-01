
/* Library Function - Single Match
    __acrt_add_locale_ref
   
   Libraries: Visual Studio 2017 Release, Visual Studio 2019 Release */

int __acrt_add_locale_ref(longlong param_1)

{
  int iVar1;
  int *piVar2;
  undefined **ppuVar3;
  undefined8 *puVar4;
  longlong lVar5;
  
  LOCK();
  *(int *)(param_1 + 0x10) = *(int *)(param_1 + 0x10) + 1;
  UNLOCK();
  piVar2 = *(int **)(param_1 + 0xe0);
  if (piVar2 != (int *)0x0) {
    LOCK();
    *piVar2 = *piVar2 + 1;
    UNLOCK();
  }
  piVar2 = *(int **)(param_1 + 0xf0);
  if (piVar2 != (int *)0x0) {
    LOCK();
    *piVar2 = *piVar2 + 1;
    UNLOCK();
  }
  piVar2 = *(int **)(param_1 + 0xe8);
  if (piVar2 != (int *)0x0) {
    LOCK();
    *piVar2 = *piVar2 + 1;
    UNLOCK();
  }
  piVar2 = *(int **)(param_1 + 0x100);
  if (piVar2 != (int *)0x0) {
    LOCK();
    *piVar2 = *piVar2 + 1;
    UNLOCK();
  }
  puVar4 = (undefined8 *)(param_1 + 0x38);
  lVar5 = 6;
  do {
    if (((undefined1 *)puVar4[-2] != &DAT_14001a778) &&
       (piVar2 = (int *)*puVar4, piVar2 != (int *)0x0)) {
      LOCK();
      *piVar2 = *piVar2 + 1;
      UNLOCK();
    }
    if ((puVar4[-3] != 0) && (piVar2 = (int *)puVar4[-1], piVar2 != (int *)0x0)) {
      LOCK();
      *piVar2 = *piVar2 + 1;
      UNLOCK();
    }
    puVar4 = puVar4 + 4;
    lVar5 = lVar5 + -1;
  } while (lVar5 != 0);
  ppuVar3 = *(undefined ***)(param_1 + 0x120);
  if ((ppuVar3 == (undefined **)0x0) || (ppuVar3 == &PTR_DAT_140011690)) {
    return 0x7fffffff;
  }
  LOCK();
  piVar2 = (int *)((longlong)ppuVar3 + 0x15c);
  iVar1 = *piVar2;
  *piVar2 = *piVar2 + 1;
  UNLOCK();
  return iVar1 + 1;
}

