
undefined8 FUN_140009dc8(longlong *param_1,longlong *param_2)

{
  longlong *plVar1;
  char cVar2;
  longlong *plVar3;
  
  if (param_1 != param_2) {
    plVar3 = param_1;
    do {
      if ((*plVar3 != 0) && (cVar2 = _guard_dispatch_icall(), cVar2 == 0)) break;
      plVar3 = plVar3 + 2;
    } while (plVar3 != param_2);
    if (plVar3 != param_2) {
      if (plVar3 != param_1) {
        plVar3 = plVar3 + -1;
        do {
          if ((plVar3[-1] != 0) && (*plVar3 != 0)) {
            _guard_dispatch_icall(0);
          }
          plVar1 = plVar3 + -1;
          plVar3 = plVar3 + -2;
        } while (plVar1 != param_1);
      }
      return 0;
    }
  }
  return 1;
}

