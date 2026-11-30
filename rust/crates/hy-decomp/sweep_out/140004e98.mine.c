
undefined8 FUN_140004e98(longlong *param_1,longlong *param_2)

{
  undefined8 uVar1;
  
  while( true ) {
    if (param_1 == param_2) {
      return 0;
    }
    if ((*param_1 != 0) && (uVar1 = _guard_dispatch_icall(), (int)uVar1 != 0)) break;
    param_1 = param_1 + 1;
  }
  return uVar1;
}

