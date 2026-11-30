
void __chkstk(void)

{
  undefined *in_RAX;
  undefined *puVar1;
  undefined *puVar2;
  longlong unaff_GS_OFFSET;
  undefined auStackX_8 [32];
  
  puVar1 = auStackX_8 + -(longlong)in_RAX;
  if (auStackX_8 < in_RAX) {
    puVar1 = (undefined *)0x0;
  }
  puVar2 = *(undefined **)(unaff_GS_OFFSET + 0x10);
  if (puVar1 < puVar2) {
    do {
      puVar2 = puVar2 + -0x1000;
      *puVar2 = 0;
    } while ((undefined *)((qword)puVar1 & 0xfffffffffffff000) != puVar2);
  }
  return;
}

