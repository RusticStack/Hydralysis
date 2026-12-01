
int * FUN_140007d14(void)

{
  int iVar1;
  longlong lVar2;
  int *piVar3;
  
  lVar2 = FUN_140005f60();
  if (((*(uint *)(lVar2 + 0x3a8) & DAT_14001a820) == 0) || (*(longlong *)(lVar2 + 0x90) == 0)) {
    __acrt_lock(5);
    piVar3 = *(int **)(lVar2 + 0x88);
    if (piVar3 != DAT_14001adf0) {
      if (piVar3 != (int *)0x0) {
        LOCK();
        iVar1 = *piVar3;
        *piVar3 = *piVar3 + -1;
        UNLOCK();
        if ((iVar1 == 1) && (piVar3 != (int *)&DAT_14001a0d0)) {
          FUN_1400066f0(piVar3);
        }
      }
      piVar3 = DAT_14001adf0;
      *(int **)(lVar2 + 0x88) = DAT_14001adf0;
      LOCK();
      *piVar3 = *piVar3 + 1;
      UNLOCK();
    }
    __acrt_unlock(5);
  }
  else {
    piVar3 = *(int **)(lVar2 + 0x88);
  }
  if (piVar3 == (int *)0x0) {
                    /* WARNING: Subroutine does not return */
    FUN_1400059d0();
  }
  return piVar3;
}

