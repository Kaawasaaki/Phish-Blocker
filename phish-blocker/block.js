// Wait for DOM to be fully loaded
window.addEventListener('DOMContentLoaded', function() {
    // Debug element
    const debugEl = document.getElementById('debug-info');

    try {
        // Get URL parameters
        const fullUrl = window.location.href;
        const searchParams = window.location.search;
        // Parse parameters
        const params = new URLSearchParams(searchParams);
        const type = params.get('type') || 'hard';
        // Corrected: Get 'reasons' (plural) and parse it as JSON
        const reasonsParam = params.get('reasons');
        let reasons = [];
        if (reasonsParam) {
            try {
                reasons = JSON.parse(decodeURIComponent(reasonsParam));
            } catch (e) {
                debugEl.textContent += 'ERROR parsing reasons JSON: ' + e.message + '\n';
                console.error('Error parsing reasons JSON:', e);
            }
        }
        const url = params.get('url');

        // Show parsed parameters
        debugEl.textContent += 'Details:\n';
        debugEl.textContent += '- type: ' + type + '\n';
        debugEl.textContent += '- reasons: ' + (reasons.length ? reasons.join(', ') : 'None') + '\n'; // Display parsed reasons
        debugEl.textContent += '- url: ' + url + '\n\n';

        // Show the block type
        const hardBlock = document.getElementById('hardBlock');
        const softBlock = document.getElementById('softBlock');

        if (type === 'hard') {
            hardBlock.style.display = 'block';
        } else if (type === 'soft') {
            softBlock.style.display = 'block';
        } else {
            hardBlock.style.display = 'block'; // Default to hard
        }

        // Add reasons if available
        if (reasons.length > 0) {
            const blockType = type === 'soft' ? 'soft' : 'hard';
            const reasonsList = document.getElementById(blockType + 'BlockReasons');
            if (reasonsList) {
                reasons.forEach(reasonText => {
                    const reasonEl = document.createElement('div');
                    reasonEl.textContent = 'Reason: ' + reasonText;
                    reasonsList.appendChild(reasonEl);
                });
            } else {
                debugEl.textContent += 'Could not find reasons list for ' + blockType + '\n';
            }
        }

        // Add URL if available
        if (url) {
            const blockType = type === 'soft' ? 'soft' : 'hard';
            const reasonsList = document.getElementById(blockType + 'BlockReasons');
            if (reasonsList) {
                const urlText = decodeURIComponent(url);
                const urlEl = document.createElement('div');
                urlEl.textContent = 'Blocked URL: ' + urlText;
                reasonsList.appendChild(urlEl);
            }
        }

        // Add event listeners for buttons - CSP compliant way
        document.getElementById('hardBackButton').addEventListener('click', goBack);
        document.getElementById('softBackButton').addEventListener('click', goBack);
        document.getElementById('proceedButton').addEventListener('click', proceedAnyway);

    } catch (error) {
        debugEl.textContent += 'ERROR: ' + error.message + '\n';
        console.error(error);
    }
});

// Function to go back
function goBack() {
    history.back();
}

// Function to proceed anyway
function proceedAnyway() {
    try {
        const params = new URLSearchParams(window.location.search);
        const url = params.get('url');
        if (url) {
            const decodedUrl = decodeURIComponent(url);
            window.location.href = decodedUrl;
        }
    } catch (error) {
        console.error('Error in proceedAnyway:', error);
        const debugEl = document.getElementById('debug-info'); // Re-get debugEl in case of error in proceedAnyway
        if (debugEl) {
            debugEl.textContent += 'Error in proceedAnyway: ' + error.message + '\n';
        }
    }
}