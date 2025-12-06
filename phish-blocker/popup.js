// Store the last 10 blocked attempts
let blockedAttempts = [];

// Listen for messages from the background script
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (message.type === 'phishingBlocked') {
        blockedAttempts.unshift({
            url: message.url,
            reasons: message.reasons,
            timestamp: new Date().toLocaleTimeString()
        });
        
        // Keep only the last 10 attempts
        if (blockedAttempts.length > 10) {
            blockedAttempts.pop();
        }
        
        updateBlockedList();
    }
});

// Update the blocked attempts list in the popup
function updateBlockedList() {
    const blockedList = document.getElementById('blockedList');
    blockedList.innerHTML = '';
    
    if (blockedAttempts.length === 0) {
        blockedList.innerHTML = '<div class="blocked-item">No phishing attempts blocked yet</div>';
        return;
    }
    
    blockedAttempts.forEach(attempt => {
        const item = document.createElement('div');
        item.className = 'blocked-item';
        
        const url = document.createElement('div');
        url.textContent = attempt.url;
        
        const reasons = document.createElement('div');
        reasons.className = 'reasons';
        reasons.textContent = `Reasons: ${attempt.reasons.join(', ')}`;
        
        const time = document.createElement('div');
        time.className = 'time';
        time.textContent = `Blocked at: ${attempt.timestamp}`;
        
        item.appendChild(url);
        item.appendChild(reasons);
        item.appendChild(time);
        blockedList.appendChild(item);
    });
}

// Initialize the popup
document.addEventListener('DOMContentLoaded', () => {
    updateBlockedList();
}); 