
qword FUN_14000dd70(longlong param_1)

{
  qword qVar1;
  longlong lVar2;
  
  qVar1 = FUN_14000ddc0(0x140000000);
  if ((int)qVar1 != 0) {
    lVar2 = FUN_14000dd20(0x140000000,param_1 + -0x140000000);
    qVar1 = 0;
    if (lVar2 != 0) {
      qVar1 = (qword)(~*(dword *)(lVar2 + 0x24) >> 0x1f);
    }
  }
  return qVar1;
}

