
/* WARNING: Function: _guard_dispatch_icall replaced with injection: guard_dispatch_icall */

void FUN_140004f0c(undefined8 *param_1)

{
  byte bVar1;
  undefined1 *puVar2;
  
  if (DAT_14001ad58 != '\0') {
    return;
  }
  LOCK();
  DAT_14001ad48 = 1;
  UNLOCK();
  if (*(int *)*param_1 == 0) {
    if (DAT_14001ad50 != DAT_14001a040) {
      bVar1 = (byte)DAT_14001a040 & 0x3f;
      (*(code *)((DAT_14001a040 ^ DAT_14001ad50) >> bVar1 |
                (DAT_14001a040 ^ DAT_14001ad50) << 0x40 - bVar1))(0,0,0);
    }
    puVar2 = &DAT_14001ada0;
  }
  else {
    if (*(int *)*param_1 != 1) goto LAB_140004f7b;
    puVar2 = &DAT_14001adb8;
  }
  FUN_1400056e4(puVar2);
LAB_140004f7b:
  if (*(int *)*param_1 == 0) {
    FUN_140004e60((undefined8 *)&DAT_1400102e0,(undefined8 *)&DAT_140010300);
  }
  FUN_140004e60((undefined8 *)&DAT_140010308,(undefined8 *)&DAT_140010310);
  if (*(int *)param_1[1] == 0) {
    DAT_14001ad58 = '\x01';
    *(undefined1 *)param_1[2] = 1;
  }
  return;
}

