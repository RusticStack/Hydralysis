
longlong FUN_140004d88(void)

{
  undefined8 uVar1;
  longlong lVar2;
  
  if (DAT_14001ad28 != 0) {
    return DAT_14001ad28;
  }
  if ((DAT_14001ad30 == 0) ||
     ((uVar1 = FUN_140004aa4(), (int)uVar1 != 0 && (uVar1 = FUN_140004c70(), (int)uVar1 != 0)))) {
    lVar2 = 0;
  }
  else {
    lVar2 = DAT_14001ad28;
  }
  return lVar2;
}

