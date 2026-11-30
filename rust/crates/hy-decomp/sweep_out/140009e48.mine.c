
undefined8 FUN_140009e48(longlong param_1,longlong param_2)

{
  for (; param_1 != param_2; param_2 = param_2 + -0x10) {
    if (*(longlong *)(param_2 + -8) != 0) {
      _guard_dispatch_icall(0);
    }
  }
  return 1;
}

