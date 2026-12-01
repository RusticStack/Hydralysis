
int __cdecl common_flush_all(bool param_1)

{
  char acStackX_8 [8];
  undefined1 auStackX_10 [8];
  int aiStackX_18 [2];
  int aiStackX_20 [2];
  int aiStack_28 [2];
  int *piStack_20;
  char *pcStack_18;
  int *piStack_10;
  
  acStackX_8[0] = '\x01';
  aiStackX_20[0] = 0;
  piStack_20 = aiStackX_20;
  aiStackX_18[0] = 0;
  pcStack_18 = acStackX_8;
  piStack_10 = aiStackX_18;
  aiStack_28[0] = 8;
  aiStack_28[1] = 8;
  FUN_14000a31c(auStackX_10,aiStack_28 + 1,&piStack_20,aiStack_28);
  if (acStackX_8[0] != '\0') {
    aiStackX_18[0] = aiStackX_20[0];
  }
  return aiStackX_18[0];
}

