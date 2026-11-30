
qword strncmp(qword *param_1,longlong param_2,qword param_3)

{
  byte bVar1;
  qword qVar2;
  
  param_2 = param_2 - (longlong)param_1;
  if (param_3 != 0) {
    do {
      if (((qword)param_1 & 7) == 0) {
        while ((((int)param_2 + (int)param_1 & 0xfffU) < 0xff9 &&
               (qVar2 = *param_1, qVar2 == *(qword *)(param_2 + (longlong)param_1)))) {
          param_1 = param_1 + 1;
          if (param_3 < 9) {
            return 0;
          }
          param_3 = param_3 - 8;
          if ((~qVar2 & qVar2 + 0xfefefefefefefeff & 0x8080808080808080) != 0) {
            return 0;
          }
        }
      }
      bVar1 = (byte)*param_1;
      if (bVar1 != *(byte *)(param_2 + (longlong)param_1)) {
        return -(qword)(bVar1 < *(byte *)(param_2 + (longlong)param_1)) | 1;
      }
      param_1 = (qword *)((longlong)param_1 + 1);
      param_3 = param_3 - 1;
    } while ((param_3 != 0) && (bVar1 != 0));
  }
  return 0;
}

