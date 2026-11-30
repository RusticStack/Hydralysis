
qword FUN_140001640(longlong param_1)

{
  qword qVar1;
  qword qVar2;
  unkuint7 Var3;
  longlong lVar4;
  
  qVar1 = 0x5a4d;
  if (sRam0000000140000000 == 0x5a4d) {
    lVar4 = (longlong)iRam000000014000003c;
    if ((*(int *)(lVar4 + 0x140000000) == 0x4550) &&
       (qVar1 = 0x20b, *(short *)(lVar4 + 0x140000018) == 0x20b)) {
      qVar2 = (qword)*(word *)(lVar4 + 0x140000014) + 0x18 + lVar4 + 0x140000000;
      qVar1 = qVar2 + (qword)*(word *)(lVar4 + 0x140000006) * 0x28;
      while( true ) {
        Var3 = (unkuint7)(qVar2 >> 8);
        if (qVar2 == qVar1) {
          return (qword)Var3 << 8;
        }
        if (((qword)*(dword *)(qVar2 + 0xc) <= param_1 - 0x140000000U) &&
           (param_1 - 0x140000000U < (qword)(*(int *)(qVar2 + 8) + *(dword *)(qVar2 + 0xc)))) break;
        qVar2 = qVar2 + 0x28;
      }
      if (*(int *)(qVar2 + 0x24) < 0) {
        return qVar2 & 0xffffffffffffff00;
      }
      return CONCAT71(Var3,1);
    }
  }
  return qVar1 & 0xffffffffffffff00;
}

