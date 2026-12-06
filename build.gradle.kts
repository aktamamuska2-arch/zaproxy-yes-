tasks.register<Exec>("assembleDebug") {
    environment("NEXT_DIST_DIR", ".next-build")
    commandLine("npm", "run", "build")
}

tasks.register<Exec>("lint") {
    commandLine("npm", "run", "lint")
}
