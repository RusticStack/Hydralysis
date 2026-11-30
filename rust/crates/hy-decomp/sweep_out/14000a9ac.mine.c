
qword FUN_14000a9ac(byte *param_1)

{
  byte bVar1;
  qword qVar2;
  
  bVar1 = *param_1;
  if (-1 < (char)bVar1) {
    return (qword)(bVar1 != 0);
  }
  if ((bVar1 & 0xe0) == 0xc0) {
    return 2;
  }
  if ((bVar1 & 0xf0) == 0xe0) {
    return 3;
  }
  qVar2 = 0xffffffff;
  if ((bVar1 & 0xf8) == 0xf0) {
    qVar2 = 4;
  }
  return qVar2;
}

