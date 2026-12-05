fn main() {
    let mine = hy_decomp::specs::coretypes_xml();
    std::fs::write(r"D:\tmp\shimcap\mine-coretypes.xml", &mine).ok();
    println!("mine len={}", mine.len());
}
