
FARPROC FUN_140009710(void)

{
  FARPROC pFVar1;
  
  if (DAT_14001d008 == (FARPROC)0xffffffffffffffff) {
    return (FARPROC)0x0;
  }
  if (DAT_14001d008 == (FARPROC)0x0) {
    pFVar1 = FUN_140009748(1,"CompareStringEx",(uint *)&DAT_140012990,(uint *)"CompareStringEx");
    return pFVar1;
  }
  return DAT_14001d008;
}

