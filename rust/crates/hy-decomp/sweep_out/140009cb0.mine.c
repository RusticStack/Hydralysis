
longlong _recalloc_base(longlong param_1,qword param_2,qword param_3)

{
  undefined4 *puVar1;
  longlong lVar2;
  qword qVar3;
  
  qVar3 = 0;
  if ((param_2 == 0) ||
     (qVar3 = 0xffffffffffffffe0 % param_2, param_3 <= 0xffffffffffffffe0 / param_2)) {
    if (param_1 == 0) {
      qVar3 = 0;
    }
    else {
      qVar3 = _msize_base(param_1,qVar3);
    }
    param_2 = param_2 * param_3;
    lVar2 = _realloc_base(param_1,param_2);
    if ((lVar2 != 0) && (qVar3 < param_2)) {
      FUN_14000ea10(lVar2 + qVar3,0,param_2 - qVar3);
    }
  }
  else {
    puVar1 = (undefined4 *)FUN_14000664c();
    *puVar1 = 0xc;
    lVar2 = 0;
  }
  return lVar2;
}

