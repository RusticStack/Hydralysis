
undefined8 FUN_14000d000(longlong param_1,longlong param_2,qword param_3)

{
  undefined4 *puVar1;
  
  if (((param_1 == 0) || (param_2 == 0)) || (0x7fffffff < param_3)) {
    puVar1 = (undefined4 *)FUN_14000664c();
    *puVar1 = 0x16;
    FUN_1400064a4();
  }
  return 0x7fffffff;
}

