/* Move the thread-local NOBITS section after .bss.
 *
 * The detached-app packer states its assumption in tools/src/elf.rs: "this
 * works so long as the nocopy sections are at the end of the MiniElf". With
 * `std`, the linker places .tbss between .text and .data, and the packer then
 * advances its flash offset by a section that occupies no file space, so the
 * IniF page-offset assertion fails by (.tbss size mod 4096). Putting TLS last
 * satisfies the assumption as written. */
SECTIONS {
  .tbss (NOLOAD) : { *(.tbss .tbss.*) *(.tdata .tdata.*) }
} INSERT AFTER .bss;
