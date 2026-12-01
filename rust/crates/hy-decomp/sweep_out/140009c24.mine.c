
bool FUN_140009c24(void)

{
  FARPROC pFVar1;
  bool bVar2;
  
  if (DAT_14001d018 == -1) {
    pFVar1 = (FARPROC)0x0;
  }
  else {
    bVar2 = DAT_14001d018 == 0;
    if (!bVar2) goto LAB_140009c5e;
    pFVar1 = FUN_140009748(3,"FlsGetValue2",(uint *)&DAT_1400129a8,(uint *)"FlsGetValue2");
  }
  bVar2 = pFVar1 == (FARPROC)0x0;
LAB_140009c5e:
  return !bVar2;
}

