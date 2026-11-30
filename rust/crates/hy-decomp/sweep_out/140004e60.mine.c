
void FUN_140004e60(longlong *param_1,longlong *param_2)

{
  if (param_1 != param_2) {
    do {
      if (*param_1 != 0) {
        _guard_dispatch_icall();
      }
      param_1 = param_1 + 1;
    } while (param_1 != param_2);
  }
  return;
}

