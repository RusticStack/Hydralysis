
void FUN_140004dc4(void)

{
  undefined8 *puVar1;
  LPVOID pvVar2;
  undefined8 *puVar3;
  
  uninitialize_environment_internal<>(&DAT_14001ad28);
  uninitialize_environment_internal<>(&DAT_14001ad30);
  free_environment<>(DAT_14001ad40);
  puVar1 = DAT_14001ad38;
  if (DAT_14001ad38 != (undefined8 *)0x0) {
    pvVar2 = (LPVOID)*DAT_14001ad38;
    puVar3 = DAT_14001ad38;
    while (pvVar2 != (LPVOID)0x0) {
      FUN_1400066f0(pvVar2);
      puVar3 = puVar3 + 1;
      pvVar2 = (LPVOID)*puVar3;
    }
    FUN_1400066f0(puVar1);
  }
  return;
}

