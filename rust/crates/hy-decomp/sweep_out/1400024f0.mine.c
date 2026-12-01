
/* WARNING: Function: _guard_dispatch_icall replaced with injection: guard_dispatch_icall */

undefined4 FUN_1400024f0(undefined4 *param_1,undefined8 param_2,undefined8 param_3)

{
  PVOID pvVar1;
  undefined4 *local_28;
  undefined8 local_20;
  
  local_28 = param_1;
  local_20 = param_3;
  pvVar1 = FUN_140002290();
  (**(code **)((longlong)pvVar1 + 0x10))(*param_1,&local_28);
  return 0;
}

