
longlong FUN_14000abec(word *param_1,undefined8 *param_2,qword param_3,undefined8 param_4,
                      longlong param_5)

{
  longlong lVar1;
  longlong lVar2;
  longlong lVar3;
  word *pwVar4;
  char *pcVar5;
  char cVar6;
  dword adStackX_8 [2];
  
  pcVar5 = (char *)*param_2;
  pwVar4 = param_1;
  if (param_1 == (word *)0x0) {
    lVar1 = 0;
    while( true ) {
      if (*pcVar5 == 0) {
        cVar6 = 1;
      }
      else if (pcVar5[1] == 0) {
        cVar6 = 2;
      }
      else {
        cVar6 = (pcVar5[2] != 0) + 3;
      }
      lVar2 = FUN_14000a9e4(0,pcVar5,cVar6,param_4,param_5);
      if (lVar2 == -1) {
        *(undefined *)(param_5 + 0x30) = 1;
        *(undefined4 *)(param_5 + 0x2c) = 0x2a;
        return -1;
      }
      if (lVar2 == 0) break;
      pcVar5 = pcVar5 + lVar2;
      lVar3 = lVar1 + 1;
      if (lVar2 != 4) {
        lVar3 = lVar1;
      }
      lVar1 = lVar3 + 1;
    }
  }
  else {
    for (; param_3 != 0; param_3 = param_3 - 1) {
      if (*pcVar5 == 0) {
        cVar6 = 1;
      }
      else if (pcVar5[1] == 0) {
        cVar6 = 2;
      }
      else {
        cVar6 = (pcVar5[2] != 0) + 3;
      }
      adStackX_8[0] = 0;
      lVar1 = FUN_14000a9e4(adStackX_8,pcVar5,cVar6,param_4,param_5);
      if (lVar1 == -1) {
        *param_2 = pcVar5;
        *(undefined *)(param_5 + 0x30) = 1;
        *(undefined4 *)(param_5 + 0x2c) = 0x2a;
        return -1;
      }
      if (lVar1 == 0) {
        pcVar5 = (char *)0x0;
        *pwVar4 = 0;
        break;
      }
      if (0xffff < adStackX_8[0]) {
        if (param_3 < 2) break;
        param_3 = param_3 - 1;
        *pwVar4 = (word)(adStackX_8[0] - 0x10000 >> 10) | 0xd800;
        pwVar4 = pwVar4 + 1;
        adStackX_8[0] = (dword)((word)(adStackX_8[0] - 0x10000) & 0x3ff | 0xdc00);
      }
      *pwVar4 = (word)adStackX_8[0];
      pcVar5 = pcVar5 + lVar1;
      pwVar4 = pwVar4 + 1;
    }
    *param_2 = pcVar5;
    lVar1 = (longlong)pwVar4 - (longlong)param_1 >> 1;
  }
  return lVar1;
}

