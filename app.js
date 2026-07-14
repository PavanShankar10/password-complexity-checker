/**
 * ShieldCrypt - Password Complexity Checker & Generator
 * Cryptographically secure, client-side only password analysis utility.
 */

document.addEventListener('DOMContentLoaded', () => {
  // --- DOM Elements ---
  const passwordInput = document.getElementById('password-input');
  const toggleVisibility = document.getElementById('toggle-visibility');
  const eyeIcon = document.getElementById('eye-icon');
  const eyeOffIcon = document.getElementById('eye-off-icon');

  // Strength Meter & Metrics
  const strengthBadge = document.getElementById('strength-badge');
  const meterFill = document.getElementById('meter-fill');
  const entropyValue = document.getElementById('entropy-value');
  const crackTime = document.getElementById('crack-time');

  // Requirements checklist
  const reqLength = document.getElementById('req-length');
  const reqUpper = document.getElementById('req-upper');
  const reqLower = document.getElementById('req-lower');
  const reqNumber = document.getElementById('req-number');
  const reqSymbol = document.getElementById('req-symbol');

  // Suggestions
  const suggestionsBox = document.getElementById('suggestions-box');
  const suggestionsList = document.getElementById('suggestions-list');

  // Generator
  const generatorOutput = document.getElementById('generator-output');
  const copyBtn = document.getElementById('copy-btn');
  const regenerateBtn = document.getElementById('regenerate-btn');
  const lengthSlider = document.getElementById('length-slider');
  const lengthVal = document.getElementById('length-val');
  const optUpper = document.getElementById('opt-upper');
  const optLower = document.getElementById('opt-lower');
  const optNumber = document.getElementById('opt-number');
  const optSymbol = document.getElementById('opt-symbol');

  // Toast
  const toast = document.getElementById('toast');
  const toastMessage = document.getElementById('toast-message');

  // --- Constants & Sets ---
  const COMMON_PASSWORDS = new Set([
    'password', '123456', '12345678', '123456789', 'qwerty', '12345', 
    'password123', 'admin', 'letmein', 'trustnoone', 'monkey', 'iloveyou'
  ]);

  // Character sets for generator
  const CHAR_SETS = {
    upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
    lower: 'abcdefghijklmnopqrstuvwxyz',
    number: '0123456789',
    symbol: '!@#$%^&*()_+-=[]{}|;:\',./<>?'
  };

  // --- State Variables ---
  let isPasswordVisible = false;

  // --- Initialize App ---
  evaluatePassword('');
  generatePassword();

  // --- Event Listeners ---

  // Checker visibility toggle
  toggleVisibility.addEventListener('click', () => {
    isPasswordVisible = !isPasswordVisible;
    if (isPasswordVisible) {
      passwordInput.type = 'text';
      eyeIcon.classList.add('hidden');
      eyeOffIcon.classList.remove('hidden');
      toggleVisibility.setAttribute('aria-label', 'Hide password');
    } else {
      passwordInput.type = 'password';
      eyeIcon.classList.remove('hidden');
      eyeOffIcon.classList.add('hidden');
      toggleVisibility.setAttribute('aria-label', 'Show password');
    }
  });

  // Password Input Listener
  passwordInput.addEventListener('input', (e) => {
    evaluatePassword(e.target.value);
  });

  // Slider change
  lengthSlider.addEventListener('input', (e) => {
    lengthVal.textContent = e.target.value;
    generatePassword();
  });

  // Checkbox state changes auto-trigger password generation
  [optUpper, optLower, optNumber, optSymbol].forEach(checkbox => {
    checkbox.addEventListener('change', generatePassword);
  });

  // Regenerate Button
  regenerateBtn.addEventListener('click', () => {
    // Add temporary rotation class for visual feedback
    const svg = regenerateBtn.querySelector('svg');
    svg.style.transition = 'transform 0.5s ease-in-out';
    svg.style.transform = 'rotate(360deg)';
    
    generatePassword();

    setTimeout(() => {
      svg.style.transition = 'none';
      svg.style.transform = 'rotate(0deg)';
    }, 500);
  });

  // Copy to Clipboard Button
  copyBtn.addEventListener('click', () => {
    const password = generatorOutput.value;
    if (password === 'Click Generate...' || !password) return;

    copyToClipboard(password);
  });


  // --- Helper Functions ---

  /**
   * Password Evaluator Core Logic
   */
  function evaluatePassword(password) {
    if (!password) {
      resetMeter();
      return;
    }

    // 1. Calculate checklist requirements
    const checks = {
      length: password.length >= 8,
      upper: /[A-Z]/.test(password),
      lower: /[a-z]/.test(password),
      number: /[0-9]/.test(password),
      symbol: /[^A-Za-z0-9]/.test(password)
    };

    // Update UI Checklist classes
    toggleChecklistState(reqLength, checks.length);
    toggleChecklistState(reqUpper, checks.upper);
    toggleChecklistState(reqLower, checks.lower);
    toggleChecklistState(reqNumber, checks.number);
    toggleChecklistState(reqSymbol, checks.symbol);

    // 2. Entropy Calculation (Information Space size evaluation)
    let poolSize = 0;
    if (checks.lower) poolSize += 26;
    if (checks.upper) poolSize += 26;
    if (checks.number) poolSize += 10;
    if (checks.symbol) poolSize += 33; // standard symbols count
    
    // Add additional pool space if any character outside typical ASCII is found
    const matchesAllClasses = (password.match(/[^A-Za-z0-9!@#$%^&*()_+\-=\[\]{}|;:',\.\/<>?]/g) || []);
    if (matchesAllClasses.length > 0) {
      poolSize += 30; // buffer for unicode or exotic characters
    }

    const entropy = poolSize > 0 ? Math.round(password.length * Math.log2(poolSize)) : 0;
    entropyValue.textContent = `${entropy} bits`;

    // 3. Time to Crack Estimation
    // We estimate time to crack based on a speed of 10 billion guesses/second (10^10)
    // representing standard high-speed offline GPU cracking attacks.
    const crackTimeSeconds = entropy > 0 ? Math.pow(2, entropy) / 1e10 : 0;
    crackTime.textContent = formatCrackTime(crackTimeSeconds);

    // 4. Score Password & Determine Strength Level
    const strength = determineStrength(password, checks, entropy);
    
    // Update Strength Meter UI
    updateMeterUI(strength);

    // 5. Generate Contextual Suggestions
    generateSuggestions(password, checks, strength);
  }

  function toggleChecklistState(element, isValid) {
    if (isValid) {
      element.classList.add('valid');
    } else {
      element.classList.remove('valid');
    }
  }

  function resetMeter() {
    strengthBadge.textContent = 'Empty';
    strengthBadge.className = 'badge empty';
    meterFill.className = 'meter-fill';
    entropyValue.textContent = '0 bits';
    crackTime.textContent = 'Instantly';
    
    // Uncheck list UI
    [reqLength, reqUpper, reqLower, reqNumber, reqSymbol].forEach(el => el.classList.remove('valid'));
    
    // Hide suggestions
    suggestionsBox.classList.add('hidden');
    suggestionsList.innerHTML = '';
  }

  /**
   * Evaluates criteria and returns a strength status object
   */
  function determineStrength(password, checks, entropy) {
    const passedCount = Object.values(checks).filter(Boolean).length;
    const lowerPass = password.toLowerCase();

    // Check for extreme vulnerabilities first
    if (COMMON_PASSWORDS.has(lowerPass)) {
      return { score: 1, label: 'Compromised', class: 'very-weak' };
    }

    // Sequence checks (e.g. 12345, abcde, qwert)
    if (isSequential(lowerPass)) {
      return { score: 1, label: 'Very Weak (Sequential)', class: 'very-weak' };
    }

    // Repeating characters (e.g. aaaaaaa)
    if (isRepeating(password)) {
      return { score: 1, label: 'Very Weak (Repeated)', class: 'very-weak' };
    }

    if (password.length < 6) {
      return { score: 1, label: 'Very Weak', class: 'very-weak' };
    }

    // Determine level by passed counts and entropy
    // Very Weak: length < 8, or very low entropy
    if (password.length < 8 || entropy < 28) {
      return { score: 1, label: 'Very Weak', class: 'very-weak' };
    }

    // Weak: 8+ length but passing only 1-2 checks or entropy < 38
    if (passedCount <= 2 || entropy < 38) {
      return { score: 2, label: 'Weak', class: 'weak' };
    }

    // Medium: passes 3-4 checks and entropy is 38-59
    if (passedCount === 3 || (entropy >= 38 && entropy < 59)) {
      return { score: 3, label: 'Medium', class: 'medium' };
    }

    // Strong: passes 4-5 checks and entropy is 59-79
    if (passedCount === 4 || (entropy >= 59 && entropy < 80)) {
      return { score: 4, label: 'Strong', class: 'strong' };
    }

    // Very Strong: passes all 5 checks and entropy is 80+
    if (passedCount === 5 && entropy >= 80) {
      return { score: 5, label: 'Very Strong', class: 'very-strong' };
    }

    // Fallback based on scores
    if (passedCount === 5) {
      return { score: 4, label: 'Strong', class: 'strong' };
    }

    return { score: 3, label: 'Medium', class: 'medium' };
  }

  function updateMeterUI(strength) {
    strengthBadge.textContent = strength.label;
    strengthBadge.className = `badge ${strength.class}`;
    meterFill.className = `meter-fill ${strength.class}`;
  }

  /**
   * Check for sequential strings
   */
  function isSequential(str) {
    if (str.length < 4) return false;
    for (let i = 0; i < str.length - 3; i++) {
      const c1 = str.charCodeAt(i);
      const c2 = str.charCodeAt(i + 1);
      const c3 = str.charCodeAt(i + 2);
      const c4 = str.charCodeAt(i + 3);
      
      // Ascending sequence check (e.g. 1234 or abcd)
      if (c2 - c1 === 1 && c3 - c2 === 1 && c4 - c3 === 1) return true;
      // Descending sequence check (e.g. 4321 or dcba)
      if (c1 - c2 === 1 && c2 - c3 === 1 && c3 - c4 === 1) return true;
    }
    return false;
  }

  /**
   * Check for repeating character patterns
   */
  function isRepeating(str) {
    if (str.length < 4) return false;
    // Check if same character repeated 4 times consecutively
    return /(.)\1\1\1/.test(str);
  }

  /**
   * Formats the brute force time estimate into human readable strings
   */
  function formatCrackTime(seconds) {
    if (seconds <= 0) return 'Instantly';
    if (seconds < 1) return 'Less than a second';
    if (seconds < 60) return `${Math.round(seconds)} second${Math.round(seconds) > 1 ? 's' : ''}`;
    
    const minutes = seconds / 60;
    if (minutes < 60) return `${Math.round(minutes)} minute${Math.round(minutes) > 1 ? 's' : ''}`;
    
    const hours = minutes / 60;
    if (hours < 24) return `${Math.round(hours)} hour${Math.round(hours) > 1 ? 's' : ''}`;
    
    const days = hours / 24;
    if (days < 30) return `${Math.round(days)} day${Math.round(days) > 1 ? 's' : ''}`;
    
    const months = days / 30.44;
    if (months < 12) return `${Math.round(months)} month${Math.round(months) > 1 ? 's' : ''}`;
    
    const years = months / 12;
    if (years < 1000) return `${Math.round(years)} year${Math.round(years) > 1 ? 's' : ''}`;
    if (years < 1000000) return `${Math.round(years / 100) / 10} centuries`;
    
    return 'Eons';
  }

  /**
   * Generates smart recommendations based on current password
   */
  function generateSuggestions(password, checks, strength) {
    const list = [];
    const lowerPass = password.toLowerCase();

    if (COMMON_PASSWORDS.has(lowerPass)) {
      list.push('This password is commonly used and highly vulnerable. Choose a new one immediately.');
    }
    if (isSequential(lowerPass)) {
      list.push('Avoid using ordered keyboard sequences (e.g. "abcd", "1234").');
    }
    if (isRepeating(password)) {
      list.push('Avoid repeating character structures (e.g. "aaaa", "1111").');
    }
    if (password.length < 12) {
      list.push('Lengthening is the single best defense. Try raising to 12+ characters.');
    }
    if (!checks.upper) {
      list.push('Add an uppercase capital letter (A-Z).');
    }
    if (!checks.lower) {
      list.push('Add a lowercase letter (a-z).');
    }
    if (!checks.number) {
      list.push('Include at least one numerical digit (0-9).');
    }
    if (!checks.symbol) {
      list.push('Include a special symbol character (e.g. @, #, $, %).');
    }

    // Update Suggestions Section in DOM
    if (list.length > 0 && strength.score < 5) {
      suggestionsList.innerHTML = '';
      list.forEach(tip => {
        const li = document.createElement('li');
        li.textContent = tip;
        suggestionsList.appendChild(li);
      });
      suggestionsBox.classList.remove('hidden');
    } else {
      suggestionsBox.classList.add('hidden');
      suggestionsList.innerHTML = '';
    }
  }

  /**
   * Password Generator core logic
   */
  function generatePassword() {
    const length = parseInt(lengthSlider.value, 10);
    const pools = [];
    const mandatoryChars = [];

    if (optUpper.checked) {
      pools.push(CHAR_SETS.upper);
      mandatoryChars.push(getRandomCharFromString(CHAR_SETS.upper));
    }
    if (optLower.checked) {
      pools.push(CHAR_SETS.lower);
      mandatoryChars.push(getRandomCharFromString(CHAR_SETS.lower));
    }
    if (optNumber.checked) {
      pools.push(CHAR_SETS.number);
      mandatoryChars.push(getRandomCharFromString(CHAR_SETS.number));
    }
    if (optSymbol.checked) {
      pools.push(CHAR_SETS.symbol);
      mandatoryChars.push(getRandomCharFromString(CHAR_SETS.symbol));
    }

    // Edge case: if no options are checked, default to Lowercase
    if (pools.length === 0) {
      optLower.checked = true;
      pools.push(CHAR_SETS.lower);
      mandatoryChars.push(getRandomCharFromString(CHAR_SETS.lower));
    }

    const combinedPool = pools.join('');
    const result = [...mandatoryChars];

    // Fill remaining password length
    const remainingLength = length - result.length;
    for (let i = 0; i < remainingLength; i++) {
      result.push(getRandomCharFromString(combinedPool));
    }

    // Cryptographic Shuffle using Fisher-Yates
    shuffleArrayCryptographically(result);

    // Update Output input value
    generatorOutput.value = result.join('');
  }

  /**
   * Selects character from a string using window.crypto
   */
  function getRandomCharFromString(str) {
    const randomBuffer = new Uint32Array(1);
    window.crypto.getRandomValues(randomBuffer);
    const randomIndex = randomBuffer[0] % str.length;
    return str[randomIndex];
  }

  /**
   * Cryptographically shuffles an array in place
   */
  function shuffleArrayCryptographically(array) {
    const randomBuffer = new Uint32Array(array.length);
    window.crypto.getRandomValues(randomBuffer);
    
    for (let i = array.length - 1; i > 0; i--) {
      // Fisher-Yates Shuffle
      const j = randomBuffer[i] % (i + 1);
      const temp = array[i];
      array[i] = array[j];
      array[j] = temp;
    }
  }

  /**
   * Secure Copy to clipboard with Toast styling
   */
  function copyToClipboard(text) {
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text)
        .then(() => showToast('Copied password to clipboard!'))
        .catch(err => {
          console.error('Failed to copy: ', err);
          fallbackCopy(text);
        });
    } else {
      fallbackCopy(text);
    }
  }

  function fallbackCopy(text) {
    const textArea = document.createElement('textarea');
    textArea.value = text;
    textArea.style.position = 'fixed'; // Avoid scrolling to bottom
    document.body.appendChild(textArea);
    textArea.focus();
    textArea.select();
    
    try {
      const successful = document.execCommand('copy');
      if (successful) {
        showToast('Copied password to clipboard!');
      } else {
        showToast('Failed to copy. Please manually select and copy.');
      }
    } catch (err) {
      console.error('Fallback copy fail: ', err);
      showToast('Failed to copy. Please manually select and copy.');
    }
    
    document.body.removeChild(textArea);
  }

  let toastTimeout;
  function showToast(message) {
    toastMessage.textContent = message;
    toast.classList.remove('hidden');
    
    // Clear existing timeouts
    if (toastTimeout) {
      clearTimeout(toastTimeout);
    }

    toastTimeout = setTimeout(() => {
      toast.classList.add('hidden');
    }, 2500);
  }
});
