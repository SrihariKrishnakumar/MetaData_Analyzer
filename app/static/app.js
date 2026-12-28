(() => {
    const tabs = Array.from(document.querySelectorAll('[role="tab"][data-tab]'));
    const panels = tabs.map((tab) => document.getElementById(tab.dataset.tab));

    function activateTab(selectedTab, moveFocus = false) {
        tabs.forEach((tab, index) => {
            const isSelected = tab === selectedTab;
            tab.classList.toggle("is-active", isSelected);
            tab.setAttribute("aria-selected", String(isSelected));
            tab.tabIndex = isSelected ? 0 : -1;
            panels[index].hidden = !isSelected;
        });
        if (moveFocus) selectedTab.focus();
    }

    tabs.forEach((tab, index) => {
        tab.addEventListener("click", () => activateTab(tab));
        tab.addEventListener("keydown", (event) => {
            let nextIndex;
            if (event.key === "ArrowRight") nextIndex = (index + 1) % tabs.length;
            if (event.key === "ArrowLeft") nextIndex = (index - 1 + tabs.length) % tabs.length;
            if (event.key === "Home") nextIndex = 0;
            if (event.key === "End") nextIndex = tabs.length - 1;
            if (nextIndex !== undefined) {
                event.preventDefault();
                activateTab(tabs[nextIndex], true);
            }
        });
    });

    const dropZone = document.getElementById("drop-zone");
    const fileInput = document.getElementById("file-upload");
    const fileStatus = document.getElementById("file-status");
    if (!dropZone || !fileInput || !fileStatus) return;

    function showFileName(file) {
        fileStatus.textContent = file ? `${file.name} · ${(file.size / (1024 * 1024)).toFixed(2)} MiB` : "Maximum file size: 20 MiB";
    }

    fileInput.addEventListener("change", () => showFileName(fileInput.files[0]));

    ["dragenter", "dragover"].forEach((eventName) => {
        dropZone.addEventListener(eventName, (event) => {
            event.preventDefault();
            dropZone.classList.add("is-dragging");
        });
    });

    ["dragleave", "dragend"].forEach((eventName) => {
        dropZone.addEventListener(eventName, () => dropZone.classList.remove("is-dragging"));
    });

    dropZone.addEventListener("drop", (event) => {
        event.preventDefault();
        dropZone.classList.remove("is-dragging");
        const [file] = event.dataTransfer.files;
        if (!file) return;
        const transfer = new DataTransfer();
        transfer.items.add(file);
        fileInput.files = transfer.files;
        showFileName(file);
    });
})();
