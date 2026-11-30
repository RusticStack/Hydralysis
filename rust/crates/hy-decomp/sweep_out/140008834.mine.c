
bool FUN_140008834(void)

{
  char cVar1;
  int aiStackX_8 [8];
  
  aiStackX_8[0] = 0;
  cVar1 = FUN_14000881c();
  if (cVar1 == 0) {
    FUN_1400098fc(aiStackX_8);
  }
  return aiStackX_8[0] != 1;
}

